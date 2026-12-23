//! The few Kafka protocol requests the Kafka collector needs, encoded by hand
//! (like the Redis collector's RESP) to avoid linking librdkafka.
//!
//! Only non-flexible versions that every broker from 0.11 up to 4.x accepts:
//! Metadata v1, ListOffsets v1, OffsetFetch v2, DescribeGroups v0,
//! ListGroups v0. PLAINTEXT listeners only.

use agent_core::CollectorError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CLIENT_ID: &str = "dodo-agent";
const MAX_RESPONSE: usize = 32 * 1024 * 1024;

const LIST_OFFSETS: (i16, i16) = (2, 1);
const METADATA: (i16, i16) = (3, 1);
const OFFSET_FETCH: (i16, i16) = (9, 2);
const DESCRIBE_GROUPS: (i16, i16) = (15, 0);
const LIST_GROUPS: (i16, i16) = (16, 0);

fn truncated() -> CollectorError {
    CollectorError::Failed("truncated Kafka response".into())
}

/// Big-endian reader over a response body.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], CollectorError> {
        if n > self.0.len() {
            return Err(truncated());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CollectorError> {
        self.bytes(N)?.try_into().map_err(|_| truncated())
    }

    fn i8(&mut self) -> Result<i8, CollectorError> {
        Ok(i8::from_be_bytes(self.array()?))
    }
    fn i16(&mut self) -> Result<i16, CollectorError> {
        Ok(i16::from_be_bytes(self.array()?))
    }
    fn i32(&mut self) -> Result<i32, CollectorError> {
        Ok(i32::from_be_bytes(self.array()?))
    }
    fn i64(&mut self) -> Result<i64, CollectorError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    /// A (nullable) string; null reads as "".
    fn string(&mut self) -> Result<String, CollectorError> {
        let len = self.i16()?.max(0) as usize;
        Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
    }

    fn skip_blob(&mut self) -> Result<(), CollectorError> {
        let len = self.i32()?.max(0) as usize;
        self.bytes(len).map(|_| ())
    }

    fn list<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, CollectorError>,
    ) -> Result<Vec<T>, CollectorError> {
        let len = self.i32()?.max(0);
        let mut out = Vec::new();
        for _ in 0..len {
            out.push(item(self)?);
        }
        Ok(out)
    }
}

fn put_string(buf: &mut Vec<u8>, s: &str) {
    buf.extend((s.len() as i16).to_be_bytes());
    buf.extend(s.as_bytes());
}

fn put_i32(buf: &mut Vec<u8>, v: i32) {
    buf.extend(v.to_be_bytes());
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Partition {
    pub index: i32,
    pub leader: i32,
    pub replicas: usize,
    pub in_sync: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Topic {
    pub name: String,
    pub internal: bool,
    pub partitions: Vec<Partition>,
}

#[derive(Debug, Default)]
pub(crate) struct Metadata {
    /// node id → "host:port" (the advertised listener).
    pub brokers: Vec<(i32, String)>,
    pub topics: Vec<Topic>,
}

/// (topic, partition, offset)
pub(crate) type Offsets = Vec<(String, i32, i64)>;

fn parse_metadata(body: &[u8]) -> Result<Metadata, CollectorError> {
    let mut r = Reader(body);
    let brokers = r.list(|r| {
        let id = r.i32()?;
        let host = r.string()?;
        let port = r.i32()?;
        r.string()?; // rack
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Ok((id, format!("{host}:{port}")))
    })?;
    r.i32()?; // controller id
    let topics = r.list(|r| {
        r.i16()?; // topic error
        let name = r.string()?;
        let internal = r.i8()? != 0;
        let partitions = r.list(|r| {
            r.i16()?; // partition error
            let index = r.i32()?;
            let leader = r.i32()?;
            let replicas = r.list(Reader::i32)?.len();
            let in_sync = r.list(Reader::i32)?.len();
            Ok(Partition {
                index,
                leader,
                replicas,
                in_sync,
            })
        })?;
        Ok(Topic {
            name,
            internal,
            partitions,
        })
    })?;
    Ok(Metadata { brokers, topics })
}

fn check(error: i16, what: &str) -> Result<(), CollectorError> {
    if error == 0 {
        Ok(())
    } else {
        Err(CollectorError::Failed(format!(
            "Kafka {what}: error code {error}"
        )))
    }
}

fn parse_list_groups(body: &[u8]) -> Result<Vec<(String, String)>, CollectorError> {
    let mut r = Reader(body);
    check(r.i16()?, "ListGroups")?;
    r.list(|r| Ok((r.string()?, r.string()?)))
}

fn parse_offset_fetch(body: &[u8]) -> Result<Offsets, CollectorError> {
    let mut r = Reader(body);
    let topics = r.list(|r| {
        let name = r.string()?;
        let partitions = r.list(|r| {
            let index = r.i32()?;
            let offset = r.i64()?;
            r.string()?; // metadata
            let error = r.i16()?;
            Ok((index, offset, error))
        })?;
        Ok((name, partitions))
    })?;
    check(r.i16()?, "OffsetFetch")?;
    Ok(topics
        .into_iter()
        .flat_map(|(name, ps)| {
            ps.into_iter()
                // -1: nothing committed for this partition.
                .filter(|(_, offset, error)| *error == 0 && *offset >= 0)
                .map(move |(index, offset, _)| (name.clone(), index, offset))
        })
        .collect())
}

fn parse_list_offsets(body: &[u8]) -> Result<Offsets, CollectorError> {
    let mut r = Reader(body);
    let topics = r.list(|r| {
        let name = r.string()?;
        let partitions = r.list(|r| {
            let index = r.i32()?;
            let error = r.i16()?;
            r.i64()?; // timestamp
            let offset = r.i64()?;
            Ok((index, error, offset))
        })?;
        Ok((name, partitions))
    })?;
    Ok(topics
        .into_iter()
        .flat_map(|(name, ps)| {
            ps.into_iter()
                .filter(|(_, error, offset)| *error == 0 && *offset >= 0)
                .map(move |(index, _, offset)| (name.clone(), index, offset))
        })
        .collect())
}

/// group → member count, for the groups the broker can describe.
fn parse_describe_groups(body: &[u8]) -> Result<Vec<(String, usize)>, CollectorError> {
    let mut r = Reader(body);
    let groups = r.list(|r| {
        let error = r.i16()?;
        let id = r.string()?;
        let state = r.string()?;
        r.string()?; // protocol type
        r.string()?; // protocol
        let members = r
            .list(|r| {
                r.string()?; // member id
                r.string()?; // client id
                r.string()?; // client host
                r.skip_blob()?; // metadata
                r.skip_blob() // assignment
            })?
            .len();
        Ok((error, id, state, members))
    })?;
    Ok(groups
        .into_iter()
        // "Dead" is also what a broker answers for groups on the newer
        // consumer protocol (KIP-848): unknown, not zero members.
        .filter(|(error, _, state, _)| *error == 0 && state != "Dead")
        .map(|(_, id, _, members)| (id, members))
        .collect())
}

/// One connection to one broker.
pub(crate) struct Broker {
    stream: TcpStream,
    correlation: i32,
}

impl Broker {
    pub async fn connect(addr: &str) -> Result<Self, CollectorError> {
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| CollectorError::Io(format!("Kafka broker {addr}: {e}")))?;
        Ok(Self {
            stream,
            correlation: 0,
        })
    }

    async fn call(&mut self, api: (i16, i16), body: &[u8]) -> Result<Vec<u8>, CollectorError> {
        let io = |e: std::io::Error| CollectorError::Io(format!("Kafka: {e}"));
        self.correlation += 1;
        let mut req = Vec::new();
        req.extend(api.0.to_be_bytes());
        req.extend(api.1.to_be_bytes());
        put_i32(&mut req, self.correlation);
        put_string(&mut req, CLIENT_ID);
        req.extend_from_slice(body);

        let mut frame = (req.len() as i32).to_be_bytes().to_vec();
        frame.extend(req);
        self.stream.write_all(&frame).await.map_err(io)?;

        let size = self.stream.read_i32().await.map_err(io)?;
        let size = usize::try_from(size)
            .ok()
            .filter(|s| (4..=MAX_RESPONSE).contains(s))
            .ok_or_else(|| {
                CollectorError::Failed("invalid Kafka response size (TLS listener?)".into())
            })?;
        let mut resp = vec![0u8; size];
        self.stream.read_exact(&mut resp).await.map_err(io)?;
        if resp[..4] != self.correlation.to_be_bytes() {
            return Err(CollectorError::Failed(
                "Kafka correlation id mismatch".into(),
            ));
        }
        resp.drain(..4);
        Ok(resp)
    }

    pub async fn metadata(&mut self) -> Result<Metadata, CollectorError> {
        // Null topic array = every topic.
        let body = self.call(METADATA, &(-1i32).to_be_bytes()).await?;
        parse_metadata(&body)
    }

    /// (group id, protocol type) of the groups this broker coordinates.
    pub async fn list_groups(&mut self) -> Result<Vec<(String, String)>, CollectorError> {
        let body = self.call(LIST_GROUPS, &[]).await?;
        parse_list_groups(&body)
    }

    /// Every committed offset of a group (ask its coordinator).
    pub async fn committed_offsets(&mut self, group: &str) -> Result<Offsets, CollectorError> {
        let mut req = Vec::new();
        put_string(&mut req, group);
        put_i32(&mut req, -1);
        let body = self.call(OFFSET_FETCH, &req).await?;
        parse_offset_fetch(&body)
    }

    pub async fn group_members(
        &mut self,
        groups: &[String],
    ) -> Result<Vec<(String, usize)>, CollectorError> {
        let mut req = Vec::new();
        put_i32(&mut req, groups.len() as i32);
        for g in groups {
            put_string(&mut req, g);
        }
        let body = self.call(DESCRIBE_GROUPS, &req).await?;
        parse_describe_groups(&body)
    }

    /// Log end offsets of partitions this broker leads.
    pub async fn end_offsets(
        &mut self,
        topics: &[(&str, Vec<i32>)],
    ) -> Result<Offsets, CollectorError> {
        let mut req = Vec::new();
        put_i32(&mut req, -1); // replica id: a consumer
        put_i32(&mut req, topics.len() as i32);
        for (name, partitions) in topics {
            put_string(&mut req, name);
            put_i32(&mut req, partitions.len() as i32);
            for p in partitions {
                put_i32(&mut req, *p);
                req.extend((-1i64).to_be_bytes()); // latest
            }
        }
        let body = self.call(LIST_OFFSETS, &req).await?;
        parse_list_offsets(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_fetch_skips_uncommitted_partitions() {
        let mut b = Vec::new();
        put_i32(&mut b, 1);
        put_string(&mut b, "orders");
        put_i32(&mut b, 2);
        for (partition, offset) in [(0i32, 42i64), (1, -1)] {
            put_i32(&mut b, partition);
            b.extend(offset.to_be_bytes());
            b.extend((-1i16).to_be_bytes()); // null metadata
            b.extend(0i16.to_be_bytes());
        }
        b.extend(0i16.to_be_bytes());
        assert_eq!(
            parse_offset_fetch(&b).unwrap(),
            vec![("orders".to_string(), 0, 42)]
        );
    }

    #[test]
    fn truncated_or_huge_counts_error_instead_of_panicking() {
        let huge = i32::MAX.to_be_bytes();
        assert!(parse_metadata(&huge).is_err());
        assert!(parse_list_offsets(&huge).is_err());
        assert!(parse_list_groups(&[0]).is_err());
    }
}
