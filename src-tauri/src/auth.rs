use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,        // user id
    pub username: String,
    pub role: String,
    pub is_admin: bool,
    pub exp: i64,           // expiration time
    pub iat: i64,           // issued at
}

pub fn get_jwt_secret() -> String {
    env::var("KRYPTON_JWT_SECRET").unwrap_or_else(|_| "krypton-admin-secret-change-in-production".to_string())
}

pub fn create_token(user_id: &str, username: &str, role: &str, is_admin: bool) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let exp = now + Duration::hours(24); // 24 hour expiry
    
    let claims = Claims {
        sub: user_id.to_string(),
        username: username.to_string(),
        role: role.to_string(),
        is_admin,
        exp: exp.timestamp(),
        iat: now.timestamp(),
    };
    
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(get_jwt_secret().as_bytes()),
    )
}

pub fn validate_token(token: &str) -> Result<TokenData<Claims>, jsonwebtoken::errors::Error> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(get_jwt_secret().as_bytes()),
        &Validation::default(),
    )
}

pub fn extract_admin_claims(token: &str) -> Option<Claims> {
    validate_token(token).ok().map(|data| data.claims)
}

pub fn is_admin_token(token: &str) -> bool {
    extract_admin_claims(token).map(|c| c.is_admin).unwrap_or(false)
}