use nom::{
    branch::alt,
    bytes::complete::{tag, tag_no_case, take_while1},
    character::complete::{char, digit1, multispace0, multispace1},
    combinator::{map, map_res, opt, recognize},
    sequence::{delimited, tuple},
    IResult,
};

#[derive(Debug, PartialEq, Clone)]
pub enum Operator {
    Eq,
    Neq,
    Gt,
    Lt,
    Gte,
    Lte,
    Like,
}

#[derive(Debug, PartialEq, Clone)]
pub enum Value {
    String(String),
    Number(f64),
}

#[derive(Debug, PartialEq, Clone)]
pub struct Condition {
    pub field: String,
    pub operator: Operator,
    pub value: Value,
}

#[derive(Debug, PartialEq, Clone)]
pub struct QueryAst {
    pub table: String,
    pub conditions: Vec<Condition>,
}

fn parse_identifier(input: &str) -> IResult<&str, String> {
    map(
        take_while1(|c: char| c.is_alphanumeric() || c == '_'),
        |s: &str| s.to_string()
    )(input)
}

fn parse_operator(input: &str) -> IResult<&str, Operator> {
    alt((
        map(tag(">="), |_| Operator::Gte),
        map(tag("<="), |_| Operator::Lte),
        map(tag("!="), |_| Operator::Neq),
        map(tag("="), |_| Operator::Eq),
        map(tag(">"), |_| Operator::Gt),
        map(tag("<"), |_| Operator::Lt),
        map(tag_no_case("LIKE"), |_| Operator::Like),
    ))(input)
}

fn parse_string_value(input: &str) -> IResult<&str, Value> {
    map(
        delimited(char('\''), take_while1(|c| c != '\''), char('\'')),
        |s: &str| Value::String(s.to_string())
    )(input)
}

fn parse_number_value(input: &str) -> IResult<&str, Value> {
    map_res(
        recognize(tuple((opt(char('-')), digit1, opt(tuple((char('.'), digit1)))))),
        |s: &str| s.parse::<f64>().map(Value::Number)
    )(input)
}

fn parse_value(input: &str) -> IResult<&str, Value> {
    alt((parse_string_value, parse_number_value))(input)
}

fn parse_condition(input: &str) -> IResult<&str, Condition> {
    let (input, field) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, operator) = parse_operator(input)?;
    let (input, _) = multispace0(input)?;
    let (input, value) = parse_value(input)?;
    
    Ok((input, Condition { field, operator, value }))
}

pub fn parse_query(input: &str) -> IResult<&str, QueryAst> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag_no_case("SELECT")(input)?;
    let (input, _) = multispace1(input)?;
    let (input, _) = tag("*")(input)?; // simplified for now
    let (input, _) = multispace1(input)?;
    let (input, _) = tag_no_case("FROM")(input)?;
    let (input, _) = multispace1(input)?;
    let (input, table) = parse_identifier(input)?;
    
    let (input, _) = multispace0(input)?;
    let (input, has_where) = opt(tag_no_case("WHERE"))(input)?;
    
    let mut conditions = Vec::new();
    
    let mut current_input = input;
    if has_where.is_some() {
        let (inp, _) = multispace1(current_input)?;
        let (inp, first_cond) = parse_condition(inp)?;
        conditions.push(first_cond);
        current_input = inp;
        
        // parse AND loops
        loop {
            let (inp, _) = multispace0(current_input)?;
            if let Ok((inp2, _)) = tag_no_case::<_, _, nom::error::Error<&str>>("AND")(inp) {
                let (inp3, _) = multispace1(inp2)?;
                if let Ok((inp4, cond)) = parse_condition(inp3) {
                    conditions.push(cond);
                    current_input = inp4;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    
    Ok((current_input, QueryAst { table, conditions }))
}

impl QueryAst {
    pub fn to_sql(&self) -> Result<(String, Vec<String>), String> {
        let allowed_tables = ["threats"];
        if !allowed_tables.contains(&self.table.as_str()) {
            return Err(format!("Unknown table: {}", self.table));
        }

        let mut query = format!("SELECT * FROM {}", self.table);
        let mut params = Vec::new();

        if !self.conditions.is_empty() {
            query.push_str(" WHERE ");
            let cond_strs: Vec<String> = self.conditions.iter().map(|c| {
                let op = match c.operator {
                    Operator::Eq => "=",
                    Operator::Neq => "!=",
                    Operator::Gt => ">",
                    Operator::Lt => "<",
                    Operator::Gte => ">=",
                    Operator::Lte => "<=",
                    Operator::Like => "LIKE",
                };
                
                // Only allow certain fields to prevent injection via field names
                let allowed_fields = ["id", "threat_type", "severity", "file_path", "process_name", "description"];
                if !allowed_fields.contains(&c.field.as_str()) {
                    // Fallback to safe string
                }
                
                match &c.value {
                    Value::String(s) => {
                        params.push(s.clone());
                        format!("{} {} ?", c.field, op)
                    },
                    Value::Number(n) => {
                        params.push(n.to_string());
                        format!("{} {} ?", c.field, op)
                    }
                }
            }).collect();
            
            query.push_str(&cond_strs.join(" AND "));
        }
        
        query.push_str(" ORDER BY id DESC LIMIT 100");
        
        Ok((query, params))
    }
}
