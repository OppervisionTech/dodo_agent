//! Cluster object state, kube-state-metrics style: Deployment replicas, HPAs
//! and PersistentVolumeClaims.
//!
//! These are cluster-wide, so only one agent of the DaemonSet may report them
//! (see `is_reporter`), otherwise every sum would be multiplied by the number
//! of nodes. PVC *usage* is not here: it needs the kubelet stats API.

use agent_core::Envelope;
use serde_json::Value;

use crate::helpers::metric_envelope;

pub(crate) const DEPLOYMENTS_PATH: &str = "/apis/apps/v1/deployments?limit=500";
pub(crate) const HPA_PATH: &str = "/apis/autoscaling/v2/horizontalpodautoscalers?limit=500";
pub(crate) const PVC_PATH: &str = "/api/v1/persistentvolumeclaims?limit=500";

fn items(list: &Value) -> impl Iterator<Item = &Value> {
    list.get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn str_at<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn num_at(v: &Value, pointer: &str) -> Option<f64> {
    v.pointer(pointer).and_then(Value::as_f64)
}

fn owner_uid(pod: &Value) -> &str {
    str_at(pod, "/metadata/ownerReferences/0/uid")
}

fn is_ready(pod: &Value) -> bool {
    pod.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|cs| {
            cs.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

/// Whether `own_pod` is the agent that reports cluster-wide state: the ready
/// pod with the smallest name among those sharing its owner (the DaemonSet).
/// `pods` is the pod list of the agent's namespace. A pod that does not find
/// itself, or has no owner (a bare pod), reports.
pub(crate) fn is_reporter(pods: &Value, own_pod: &str) -> bool {
    let Some(owner) = items(pods)
        .find(|p| str_at(p, "/metadata/name") == own_pod)
        .map(owner_uid)
        .filter(|uid| !uid.is_empty())
    else {
        return true;
    };
    items(pods)
        .filter(|p| owner_uid(p) == owner && is_ready(p))
        .map(|p| str_at(p, "/metadata/name"))
        .min()
        .map_or(true, |first| own_pod <= first)
}

pub(crate) fn deployment_metrics(list: &Value) -> Vec<Envelope> {
    let mut out = Vec::new();
    for d in items(list) {
        let labels = [
            ("namespace", str_at(d, "/metadata/namespace")),
            ("deployment", str_at(d, "/metadata/name")),
        ];
        // The API omits status counters that are zero.
        let status = |field: &str| num_at(d, &format!("/status/{field}")).unwrap_or(0.0);
        for (name, v) in [
            (
                "k8s.deployment.replicas.desired",
                num_at(d, "/spec/replicas").unwrap_or(1.0),
            ),
            (
                "k8s.deployment.replicas.available",
                status("availableReplicas"),
            ),
            ("k8s.deployment.replicas.ready", status("readyReplicas")),
            ("k8s.deployment.replicas.updated", status("updatedReplicas")),
            (
                "k8s.deployment.replicas.unavailable",
                status("unavailableReplicas"),
            ),
        ] {
            out.push(metric_envelope(name, v, &labels, "gauge"));
        }
    }
    out
}

pub(crate) fn hpa_metrics(list: &Value) -> Vec<Envelope> {
    let mut out = Vec::new();
    for h in items(list) {
        let target = format!(
            "{}/{}",
            str_at(h, "/spec/scaleTargetRef/kind"),
            str_at(h, "/spec/scaleTargetRef/name")
        );
        let labels = [
            ("namespace", str_at(h, "/metadata/namespace")),
            ("hpa", str_at(h, "/metadata/name")),
            ("target", target.as_str()),
        ];
        for (name, v) in [
            (
                "k8s.hpa.replicas.min",
                num_at(h, "/spec/minReplicas").or(Some(1.0)),
            ),
            ("k8s.hpa.replicas.max", num_at(h, "/spec/maxReplicas")),
            (
                "k8s.hpa.replicas.current",
                num_at(h, "/status/currentReplicas").or(Some(0.0)),
            ),
            (
                "k8s.hpa.replicas.desired",
                num_at(h, "/status/desiredReplicas"),
            ),
        ] {
            if let Some(v) = v {
                out.push(metric_envelope(name, v, &labels, "gauge"));
            }
        }
    }
    out
}

pub(crate) fn pvc_metrics(list: &Value) -> Vec<Envelope> {
    let mut out = Vec::new();
    for c in items(list) {
        let phase = str_at(c, "/status/phase");
        let labels = [
            ("namespace", str_at(c, "/metadata/namespace")),
            ("persistentvolumeclaim", str_at(c, "/metadata/name")),
            ("storageclass", str_at(c, "/spec/storageClassName")),
            ("phase", phase),
        ];
        let bytes = |pointer: &str| {
            c.pointer(pointer)
                .and_then(Value::as_str)
                .and_then(crate::kubernetes::parse_memory)
        };
        for (name, v) in [
            ("k8s.pvc.bound", Some(f64::from(phase == "Bound"))),
            (
                "k8s.pvc.requested_bytes",
                bytes("/spec/resources/requests/storage"),
            ),
            ("k8s.pvc.capacity_bytes", bytes("/status/capacity/storage")),
        ] {
            if let Some(v) = v {
                // `phase` only on the bound gauge: elsewhere it would start a
                // new series every time the claim changes state.
                let l = if name == "k8s.pvc.bound" {
                    &labels[..]
                } else {
                    &labels[..3]
                };
                out.push(metric_envelope(name, v, l, "gauge"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::MetricPayload;
    use prost::Message;
    use serde_json::json;

    fn values(envelopes: &[Envelope]) -> Vec<(String, f64)> {
        envelopes
            .iter()
            .map(|e| {
                let m = MetricPayload::decode(e.payload.as_slice()).unwrap();
                (m.name, m.value)
            })
            .collect()
    }

    #[test]
    fn deployment_zero_counters_are_omitted_by_the_api() {
        let list = json!({"items": [{"metadata": {"namespace": "shop", "name": "api"},
            "spec": {"replicas": 3}, "status": {"unavailableReplicas": 3}}]});
        let v = values(&deployment_metrics(&list));
        assert!(v.contains(&("k8s.deployment.replicas.desired".into(), 3.0)));
        assert!(v.contains(&("k8s.deployment.replicas.available".into(), 0.0)));
        assert!(v.contains(&("k8s.deployment.replicas.unavailable".into(), 3.0)));
    }

    #[test]
    fn hpa_and_pvc_values() {
        let hpa = json!({"items": [{"metadata": {"namespace": "shop", "name": "api"},
            "spec": {"maxReplicas": 5, "scaleTargetRef": {"kind": "Deployment", "name": "api"}},
            "status": {"currentReplicas": 2, "desiredReplicas": 4}}]});
        let v = values(&hpa_metrics(&hpa));
        assert!(v.contains(&("k8s.hpa.replicas.min".into(), 1.0)));
        assert!(v.contains(&("k8s.hpa.replicas.desired".into(), 4.0)));

        let pvc = json!({"items": [{"metadata": {"namespace": "db", "name": "data"},
            "spec": {"resources": {"requests": {"storage": "1Gi"}}},
            "status": {"phase": "Pending"}}]});
        assert_eq!(
            values(&pvc_metrics(&pvc)),
            vec![
                ("k8s.pvc.bound".into(), 0.0),
                ("k8s.pvc.requested_bytes".into(), 1_073_741_824.0)
            ]
        );
    }

    #[test]
    fn one_ready_daemonset_pod_reports() {
        let pod = |name: &str, owner: &str, ready: &str| {
            json!({"metadata": {"name": name, "ownerReferences": [{"uid": owner}]},
                "status": {"conditions": [{"type": "Ready", "status": ready}]}})
        };
        let pods = json!({"items": [
            pod("agent-a", "ds", "False"),
            pod("agent-b", "ds", "True"),
            pod("agent-c", "ds", "True"),
            pod("aaa-other", "rs", "True"),
        ]});
        assert!(is_reporter(&pods, "agent-b"));
        assert!(!is_reporter(&pods, "agent-c"));
        assert!(is_reporter(&pods, "unknown-pod"));
    }
}
