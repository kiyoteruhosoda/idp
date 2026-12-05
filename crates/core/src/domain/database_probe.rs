//! Port for looking at the database itself: is it reachable, and which schema does it carry.
//!
//! Health reporting needs this, and the presentation layer must not hold the connection pool to
//! find out. Implemented in the infrastructure layer.

use crate::domain::error::Result;
use async_trait::async_trait;

#[async_trait]
pub trait DatabaseProbe: Send + Sync {
    /// Runs a trivial query. `Err` when the database does not answer.
    async fn ping(&self) -> Result<()>;
    /// Highest migration applied to the database. `Ok(None)` if none is applied; `Err` if the
    /// migration table cannot be read (an operational failure, not "the schema is behind").
    async fn applied_schema_version(&self) -> Result<Option<i64>>;
    /// Highest migration this build carries.
    fn expected_schema_version(&self) -> Option<i64>;
}
