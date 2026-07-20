//! Threat Hunting DSL Module
//!
//! Provides a SQL-like query language for threat hunting across
//! process events, network flows, file events, and audit logs.

mod executor;

use std::sync::Arc;

use crate::database::Database;

pub use executor::{QueryExecutor, SelectQuery, QueryResult, Condition, ComparisonOp, Value, TimeUnit, LogicOp, WhereClause, HuntingError, parse_query};

/// Execute a hunting query against the database
pub async fn execute_query(
    db: Arc<Database>,
    query: &str,
) -> Result<QueryResult, HuntingError> {
    let select_query = parse_query(query)?;
    let executor = QueryExecutor::new(db);
    executor.execute(select_query).await.map_err(|e| HuntingError::Execute(e))
}