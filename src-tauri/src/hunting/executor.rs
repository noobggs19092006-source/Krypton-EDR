use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use sqlx::{Row, Column};
use tracing::info;

use crate::database::Database;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ComparisonOp {
    Eq, Ne, Gt, Lt, Gte, Lte, Like, NotLike, In, NotIn,
}

#[derive(Debug)]
pub enum Value {
    String(String),
    Number(f64),
    Boolean(bool),
    Now,
    Interval { value: i64, unit: TimeUnit },
    List(Vec<String>),
}

#[derive(Debug)]
pub enum TimeUnit {
    Second, Minute, Hour, Day, Week, Month, Year,
}

#[derive(Debug)]
pub enum LogicOp {
    And, Or,
}

#[derive(Debug)]
pub struct Condition {
    pub field: String,
    pub operator: ComparisonOp,
    pub value: Value,
}

#[derive(Debug)]
pub struct WhereClause {
    pub conditions: Vec<Condition>,
    pub logic: LogicOp,
}

#[derive(Debug)]
pub struct SelectQuery {
    pub fields: Vec<String>,
    pub table: String,
    pub where_clause: Option<WhereClause>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

#[derive(Debug, serde::Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<HashMap<String, serde_json::Value>>,
    pub total_count: usize,
    pub execution_time_ms: u64,
}

#[derive(Debug)]
pub enum HuntingError {
    Parse(String),
    Execute(String),
}

impl std::fmt::Display for HuntingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HuntingError::Parse(msg) => write!(f, "Parse error: {}", msg),
            HuntingError::Execute(msg) => write!(f, "Execution error: {}", msg),
        }
    }
}

impl std::error::Error for HuntingError {}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

fn parse_ident(src: &str) -> Option<(&str, &str)> {
    let src = src.trim_start();
    if src.is_empty() { return None; }
    let end = src.find(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
        .unwrap_or(src.len());
    if end == 0 { return None; }
    let (ident, rest) = src.split_at(end);
    Some((ident, rest.trim_start()))
}

fn expect_token<'a>(src: &'a str, token: &str) -> Result<&'a str, HuntingError> {
    let src = src.trim_start();
    if src.to_uppercase().starts_with(&token.to_uppercase()) {
        Ok(src[token.len()..].trim_start())
    } else {
        Err(HuntingError::Parse(format!("Expected '{}', got '{}'", token, src.chars().take(10).collect::<String>())))
    }
}

fn parse_string_literal(src: &str) -> Result<(&str, String, &str), HuntingError> {
    let src = src.trim_start();
    if !src.starts_with('\'') {
        return Err(HuntingError::Parse("Expected string literal starting with '".to_string()));
    }
    let mut chars = src[1..].char_indices();
    let mut s = String::new();
    loop {
        match chars.next() {
            None => return Err(HuntingError::Parse("Unterminated string literal".to_string())),
            Some((_, '\'')) => {
                // Check for escaped single quote (doubled)
                if let Some((_, '\'')) = chars.clone().next() {
                    chars.next();
                    s.push('\'');
                } else {
                    let end = 1 + chars.as_str().len() + 1;
                    return Ok((&src[..end], s, src[end..].trim_start()));
                }
            }
            Some((_, c)) => s.push(c),
        }
    }
}

fn parse_number_literal(src: &str) -> Result<(&str, f64, &str), HuntingError> {
    let src = src.trim_start();
    let end = src.find(|c: char| !c.is_digit(10) && c != '.' && c != '-')
        .unwrap_or(src.len());
    if end == 0 {
        return Err(HuntingError::Parse("Expected number".to_string()));
    }
    let (num_str, rest) = src.split_at(end);
    let n: f64 = num_str.parse().map_err(|_| HuntingError::Parse(format!("Invalid number: {}", num_str)))?;
    Ok((num_str, n, rest.trim_start()))
}

fn parse_value(src: &str) -> Result<(&str, Value, &str), HuntingError> {
    let src = src.trim_start();
    if src.is_empty() {
        return Err(HuntingError::Parse("Expected value".to_string()));
    }
    if src.starts_with('\'') {
        let (full, s, rest) = parse_string_literal(src)?;
        Ok((full, Value::String(s), rest))
    } else if src.to_uppercase().starts_with("NOW") {
        Ok(("NOW", Value::Now, src[3..].trim_start()))
    } else if src.to_uppercase().starts_with("TRUE") {
        Ok(("TRUE", Value::Boolean(true), src[4..].trim_start()))
    } else if src.to_uppercase().starts_with("FALSE") {
        Ok(("FALSE", Value::Boolean(false), src[5..].trim_start()))
    } else {
        let (full, n, rest) = parse_number_literal(src)?;
        Ok((full, Value::Number(n), rest))
    }
}

fn parse_comparison_op(src: &str) -> Option<(ComparisonOp, &str)> {
    let src = src.trim_start();
    if src.starts_with(">=") { Some((ComparisonOp::Gte, &src[2..].trim_start())) }
    else if src.starts_with("<=") { Some((ComparisonOp::Lte, &src[2..].trim_start())) }
    else if src.starts_with("!=") { Some((ComparisonOp::Ne, &src[2..].trim_start())) }
    else if src.starts_with('>') { Some((ComparisonOp::Gt, &src[1..].trim_start())) }
    else if src.starts_with('<') { Some((ComparisonOp::Lt, &src[1..].trim_start())) }
    else if src.starts_with('=') { Some((ComparisonOp::Eq, &src[1..].trim_start())) }
    else { None }
}

fn parse_in_list(src: &str) -> Result<(Vec<String>, &str), HuntingError> {
    let src = src.trim_start();
    if !src.starts_with('(') {
        return Err(HuntingError::Parse("Expected '(' after IN".to_string()));
    }
    let mut rest = src[1..].trim_start();
    let mut items = Vec::new();
    loop {
        if rest.starts_with(')') {
            return Ok((items, rest[1..].trim_start()));
        }
        if !items.is_empty() {
            if !rest.starts_with(',') {
                return Err(HuntingError::Parse("Expected ',' or ')' in list".to_string()));
            }
            rest = rest[1..].trim_start();
        }
        let (_, val, r) = parse_value(rest)?;
        match val {
            Value::String(s) => items.push(s),
            Value::Number(n) => items.push(n.to_string()),
            Value::Boolean(b) => items.push(if b { "1" } else { "0" }.to_string()),
            _ => return Err(HuntingError::Parse("Invalid value in IN list".to_string())),
        }
        rest = r;
    }
}

fn parse_condition(src: &str) -> Result<(&str, Condition, &str), HuntingError> {
    let src = src.trim_start();
    let (field_str, rest) = parse_ident(src).ok_or_else(|| HuntingError::Parse("Expected field name".to_string()))?;
    let rest = rest.trim_start();

    // Handle IN / NOT IN
    if rest.to_uppercase().starts_with("IN") {
        let rest = rest[2..].trim_start();
        let (items, rest) = parse_in_list(rest)?;
        let cond_src = &src[..src.len() - rest.len()];
        return Ok((cond_src, Condition { field: field_str.to_string(), operator: ComparisonOp::In, value: Value::List(items) }, rest));
    }
    if rest.to_uppercase().starts_with("NOT IN") {
        let rest = rest[6..].trim_start();
        let (items, rest) = parse_in_list(rest)?;
        return Ok((&src[..0], Condition { field: field_str.to_string(), operator: ComparisonOp::NotIn, value: Value::List(items) }, rest));
    }
    if rest.to_uppercase().starts_with("LIKE") {
        let rest = rest[4..].trim_start();
        let (full, s, rest) = parse_string_literal(rest)?;
        return Ok((full, Condition { field: field_str.to_string(), operator: ComparisonOp::Like, value: Value::String(s) }, rest));
    }
    if rest.to_uppercase().starts_with("NOT LIKE") {
        let rest = rest[8..].trim_start();
        let (full, s, rest) = parse_string_literal(rest)?;
        return Ok((full, Condition { field: field_str.to_string(), operator: ComparisonOp::NotLike, value: Value::String(s) }, rest));
    }

    let (op, rest) = parse_comparison_op(rest).ok_or_else(|| HuntingError::Parse("Expected comparison operator".to_string()))?;
    let (_, value, rest) = parse_value(rest)?;
    Ok((src, Condition { field: field_str.to_string(), operator: op, value }, rest))
}

fn parse_fields(src: &str) -> Result<(Vec<String>, &str), HuntingError> {
    let src = src.trim_start();
    if src.starts_with('*') {
        return Ok((vec!["*".to_string()], src[1..].trim_start()));
    }
    let mut fields = Vec::new();
    let mut rest = src;
    loop {
        let (name, r) = parse_ident(rest).ok_or_else(|| HuntingError::Parse("Expected field name".to_string()))?;
        fields.push(name.to_string());
        rest = r;
        if rest.starts_with(',') {
            rest = rest[1..].trim_start();
        } else {
            break;
        }
    }
    Ok((fields, rest))
}

pub fn parse_query(input: &str) -> Result<SelectQuery, HuntingError> {
    let src = input.trim();
    let src = expect_token(src, "SELECT")?;

    let (fields, src) = parse_fields(src)?;
    let src = expect_token(src, "FROM")?;

    let (table, mut src) = parse_ident(src).ok_or_else(|| HuntingError::Parse("Expected table name".to_string()))?;
    let table = table.to_string();

    let mut where_clause = None;
    let mut limit = None;
    let mut offset = None;

    loop {
        src = src.trim_start();
        if src.is_empty() { break; }

        if src.to_uppercase().starts_with("WHERE") {
            src = src[5..].trim_start();
            let mut conditions = Vec::new();
            let mut logic = LogicOp::And;

            loop {
                let (_, cond, rest) = parse_condition(src)?;
                conditions.push(cond);
                src = rest.trim_start();

                if src.to_uppercase().starts_with("AND") {
                    logic = LogicOp::And;
                    src = src[3..].trim_start();
                } else if src.to_uppercase().starts_with("OR") {
                    logic = LogicOp::Or;
                    src = src[2..].trim_start();
                } else {
                    break;
                }
            }

            where_clause = Some(WhereClause { conditions, logic });

        } else if src.to_uppercase().starts_with("LIMIT") {
            src = src[5..].trim_start();
            let (_, n, rest) = parse_number_literal(src)?;
            limit = Some(n as u64);
            src = rest;
        } else if src.to_uppercase().starts_with("OFFSET") {
            src = src[6..].trim_start();
            let (_, n, rest) = parse_number_literal(src)?;
            offset = Some(n as u64);
            src = rest;
        } else {
            break;
        }
    }

    Ok(SelectQuery { fields, table, where_clause, limit, offset })
}

// ---------------------------------------------------------------------------
// SQL value escaping
// ---------------------------------------------------------------------------

fn escape_sql_value(value: &Value) -> String {
    match value {
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        Value::Number(n) => n.to_string(),
        Value::Boolean(b) => if *b { "1".to_string() } else { "0".to_string() },
        Value::Now => {
            let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
            format!("'{}'", now)
        }
        Value::Interval { value, unit } => {
            let seconds = match unit {
                TimeUnit::Second => *value,
                TimeUnit::Minute => value * 60,
                TimeUnit::Hour => value * 3600,
                TimeUnit::Day => value * 86400,
                TimeUnit::Week => value * 604800,
                TimeUnit::Month => value * 2592000,
                TimeUnit::Year => value * 31536000,
            };
            let dt = chrono::Utc::now() - chrono::Duration::seconds(seconds);
            let formatted = dt.format("%Y-%m-%d %H:%M:%S").to_string();
            format!("'{}'", formatted)
        }
        Value::List(items) => {
            let escaped: Vec<String> = items.iter().map(|s| format!("'{}'", s.replace('\'', "''"))).collect();
            format!("({})", escaped.join(","))
        }
    }
}

fn escape_value_as_param(value: &Value) -> String {
    escape_sql_value(value)
}

// ---------------------------------------------------------------------------
// QueryExecutor
// ---------------------------------------------------------------------------

pub struct QueryExecutor {
    db: Arc<Database>,
}

impl QueryExecutor {
    pub fn new(db: Arc<Database>) -> Self {
        Self { db }
    }

    pub async fn execute(&self, query: SelectQuery) -> Result<QueryResult, String> {
        let start = Instant::now();

        let (sql, _) = self.build_sql(&query)?;
        info!("Executing hunting query: {}", sql);

        let mut conn = self.db.pool().acquire().await.map_err(|e| e.to_string())?;

        let count_sql = self.build_count_sql(&query)?;
        let total_count: i64 = sqlx::query_scalar(&count_sql)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;

        let rows = sqlx::query(&sql)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;

        let columns = if query.fields.len() == 1 && query.fields[0] == "*" {
            if let Some(row) = rows.first() {
                row.columns().iter().map(|c| c.name().to_string()).collect()
            } else {
                self.get_table_columns(&query.table).await?
            }
        } else {
            query.fields.clone()
        };

        let mut result_rows = Vec::new();
        for row in rows {
            let mut map = HashMap::new();
            for (i, col) in columns.iter().enumerate() {
                let value = self.row_get_value(&row, i).await?;
                map.insert(col.clone(), value);
            }
            result_rows.push(map);
        }

        let execution_time = start.elapsed().as_millis() as u64;

        Ok(QueryResult {
            columns,
            rows: result_rows,
            total_count: total_count as usize,
            execution_time_ms: execution_time,
        })
    }

    fn build_sql(&self, query: &SelectQuery) -> Result<(String, Vec<String>), String> {
        let fields = if query.fields.len() == 1 && query.fields[0] == "*" {
            "*".to_string()
        } else {
            query.fields.iter().map(|f| self.quote_ident(f)).collect::<Vec<_>>().join(", ")
        };

        let table = self.quote_ident(&query.table);
        let mut sql = format!("SELECT {} FROM {}", fields, table);

        if let Some(where_clause) = &query.where_clause {
            let where_sql = self.build_where(where_clause)?;
            sql.push_str(" WHERE ");
            sql.push_str(&where_sql);
        }

        if let Some(limit) = query.limit {
            sql.push_str(&format!(" LIMIT {}", limit));
        }
        if let Some(offset) = query.offset {
            sql.push_str(&format!(" OFFSET {}", offset));
        }

        Ok((sql, Vec::new()))
    }

    fn build_count_sql(&self, query: &SelectQuery) -> Result<String, String> {
        let table = self.quote_ident(&query.table);
        let mut sql = format!("SELECT COUNT(*) FROM {}", table);

        if let Some(where_clause) = &query.where_clause {
            let where_sql = self.build_where(where_clause)?;
            sql.push_str(" WHERE ");
            sql.push_str(&where_sql);
        }

        Ok(sql)
    }

    fn build_where(&self, clause: &WhereClause) -> Result<String, String> {
        let mut parts = Vec::new();
        for condition in &clause.conditions {
            let field = self.quote_ident(&condition.field);
            let op = match condition.operator {
                ComparisonOp::Eq => "=",
                ComparisonOp::Ne => "!=",
                ComparisonOp::Gt => ">",
                ComparisonOp::Lt => "<",
                ComparisonOp::Gte => ">=",
                ComparisonOp::Lte => "<=",
                ComparisonOp::Like => "LIKE",
                ComparisonOp::NotLike => "NOT LIKE",
                ComparisonOp::In => "IN",
                ComparisonOp::NotIn => "NOT IN",
            };
            let value_sql = escape_value_as_param(&condition.value);
            parts.push(format!("{} {} {}", field, op, value_sql));
        }

        let joiner = match clause.logic {
            LogicOp::And => " AND ",
            LogicOp::Or => " OR ",
        };

        Ok(parts.join(joiner))
    }

    fn quote_ident(&self, ident: &str) -> String {
        if ident.contains('.') {
            ident.split('.')
                .map(|p| format!("\"{}\"", p))
                .collect::<Vec<_>>()
                .join(".")
        } else {
            format!("\"{}\"", ident)
        }
    }

    async fn get_table_columns(&self, table: &str) -> Result<Vec<String>, String> {
        let sql = match table {
            "threats" => "PRAGMA table_info(threats)",
            "process_events" => "PRAGMA table_info(process_events)",
            "network_flows" => "PRAGMA table_info(network_flows)",
            "file_events" => "PRAGMA table_info(file_events)",
            "audit_logs" => "PRAGMA table_info(audit_logs)",
            _ => return Err(format!("Unknown table: {}", table)),
        };

        let mut conn = self.db.pool().acquire().await.map_err(|e| e.to_string())?;
        let rows = sqlx::query(sql).fetch_all(&mut *conn).await.map_err(|e| e.to_string())?;

        Ok(rows.iter().map(|r| r.get::<String, _>("name")).collect())
    }

    async fn row_get_value(&self, row: &sqlx::sqlite::SqliteRow, index: usize) -> Result<serde_json::Value, String> {
        if let Ok(v) = row.try_get::<String, _>(index) {
            Ok(serde_json::Value::String(v))
        } else if let Ok(v) = row.try_get::<i64, _>(index) {
            Ok(serde_json::Value::Number(serde_json::Number::from(v)))
        } else if let Ok(v) = row.try_get::<f64, _>(index) {
            Ok(serde_json::Value::Number(serde_json::Number::from_f64(v).unwrap_or(serde_json::Number::from(0))))
        } else if let Ok(v) = row.try_get::<bool, _>(index) {
            Ok(serde_json::Value::Bool(v))
        } else {
            Ok(serde_json::Value::Null)
        }
    }
}
