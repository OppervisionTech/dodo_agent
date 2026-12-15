//! Agent Command Channel — receives and executes platform commands.
//!
//! Maintains a persistent bidirectional gRPC stream with the ingestor's
//! CommandService. The platform sends AgentCommand messages; this crate
//! dispatches them to the CommandExecutor, then sends AgentCommandResult
//! back on the stream.
//!
//! Reconnects automatically with exponential backoff if the stream drops.

mod channel;
mod executor;
#[cfg(unix)]
mod host;
#[cfg(unix)]
mod remediation;

pub use channel::CommandChannel;
pub use executor::CommandExecutor;
#[cfg(unix)]
pub use host::serve_script_runner;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum CommandError {
    #[error("transport error: {0}")]
    Transport(String),
    /// PermissionDenied before the stream delivered a command: the server
    /// refuses this agent (HU285 D7). Carries the sanitized server message.
    #[error("refused by upstream: {0}")]
    Refused(String),
    /// Unauthenticated before the stream delivered a command.
    #[error("not authenticated by upstream: {0}")]
    Unauthenticated(String),
    #[error("execution failed: {0}")]
    Execution(String),
    #[error("unknown command type")]
    UnknownCommand,
}

#[cfg(test)]
#[path = "../../../tests/support/network.rs"]
mod test_network;

#[cfg(test)]
#[path = "../../../tests/support/logs.rs"]
mod test_logs;
