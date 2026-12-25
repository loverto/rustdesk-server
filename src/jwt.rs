use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::env;
pub static SECRET: Lazy<String> =
    Lazy::new(|| env::var("RUSTDESK_API_JWT_KEY").unwrap_or_else(|_| "".to_string()));

// 定义一个结构体来表示 JWT 的 payload
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    user_id: u32,
    exp: usize,
}

pub fn generate_token(user_id: u32, exp: i64) -> Result<String, String> {
    if SECRET.is_empty() || user_id == 0 || exp <= 0 {
        return Err("Token signing unavailable or invalid claims".to_string());
    }
    let claims = Claims {
        user_id,
        exp: (chrono::Utc::now() + chrono::Duration::seconds(exp)).timestamp() as usize,
    };

    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(SECRET.as_ref()),
    );

    match token {
        Ok(t) => Ok(t),
        Err(e) => Err(e.to_string()),
    }
}
// 验证 JWT 的函数
pub fn verify_token(token: &str) -> Result<Claims, String> {
    verify_with_secret(token, SECRET.as_ref())
}

fn verify_with_secret(token: &str, secret: &str) -> Result<Claims, String> {
    if secret.is_empty() {
        return Err("Token verification unavailable".to_string());
    }
    let validation = Validation::new(Algorithm::HS256);

    let decoded = decode::<Claims>(
        &token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    );
    match decoded {
        Ok(token_data) => {
            let now = chrono::Utc::now().timestamp() as usize;
            if token_data.claims.user_id != 0 && token_data.claims.exp > now {
                Ok(token_data.claims)
            } else {
                Err("Token status invalid or expired".to_string())
            }
        }
        Err(_) => Err("Invalid token".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_for(user_id: u32, exp: usize, key: &[u8]) -> String {
        encode(
            &Header::default(),
            &Claims { user_id, exp },
            &EncodingKey::from_secret(key),
        ).unwrap()
    }

    #[test]
    fn valid_existing_account_claim_accepted() {
        let secret = "synthetic-test-key";
        let exp = (chrono::Utc::now() + chrono::Duration::minutes(5)).timestamp() as usize;
        assert!(verify_with_secret(&token_for(42, exp, secret.as_bytes()), secret).is_ok());
    }

    #[test]
    fn unavailable_invalid_and_expired_credentials_are_rejected() {
        let exp = (chrono::Utc::now() + chrono::Duration::minutes(5)).timestamp() as usize;
        let token = token_for(42, exp, b"synthetic-test-key");
        assert!(verify_with_secret(&token, "").is_err());
        assert!(verify_with_secret(&token, "different-synthetic-key").is_err());
        assert!(verify_with_secret("invalid", "synthetic-test-key").is_err());
        let expired = (chrono::Utc::now() - chrono::Duration::minutes(5)).timestamp() as usize;
        assert!(verify_with_secret(&token_for(42, expired, b"synthetic-test-key"), "synthetic-test-key").is_err());
        assert!(verify_with_secret(&token_for(0, exp, b"synthetic-test-key"), "synthetic-test-key").is_err());
    }
}
