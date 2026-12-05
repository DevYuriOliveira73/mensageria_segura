use std::collections::HashMap;

use tokio::sync::Mutex;

use crate::auth::oauth::transaction::OAuthTransaction;

const TRANS_TTL: std::time::Duration = std::time::Duration::from_mins(10);

pub struct OAuthStore {
    store: Mutex<HashMap<String, OAuthTransaction>>,
}

impl OAuthStore {
    pub fn new() -> Self {
        Self { store: Mutex::new(HashMap::new()) }
    }

    pub async fn insert(&self, transaction: OAuthTransaction) {
        let mut store = self.store.lock().await;
        store.insert(transaction.state.clone(), transaction);
    }

    pub async fn consume(&self, state: &str) -> Option<OAuthTransaction> {
        let mut store = self.store.lock().await;
        let transaction: OAuthTransaction = store.remove(state)?;
        
        if transaction.created_at.elapsed() >= TRANS_TTL {
            return None;
        }
        
        return Some(transaction);
    }
}
