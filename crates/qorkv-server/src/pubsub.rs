use qorkv_core::security::TenantId;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct PubSubMessage {
    pub channel: String,
    pub payload: Vec<u8>,
}

/// Strictly tenant-isolated Pub/Sub broker keyed by `(TenantId, channel)`.
/// Tenant A's PUBLISH can never be received by Tenant B's SUBSCRIBE.
pub struct PubSubBroker {
    channels: Mutex<HashMap<(TenantId, String), broadcast::Sender<PubSubMessage>>>,
}

impl Default for PubSubBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl PubSubBroker {
    pub fn new() -> Self {
        Self {
            channels: Mutex::new(HashMap::new()),
        }
    }

    pub fn subscribe(&self, tenant: TenantId, channel: &str) -> broadcast::Receiver<PubSubMessage> {
        let mut map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 256 {
            map.retain(|_, tx| tx.receiver_count() > 0);
        }
        let tx = map
            .entry((tenant, channel.to_string()))
            .or_insert_with(|| broadcast::channel(256).0);
        tx.subscribe()
    }

    pub fn publish(&self, tenant: TenantId, channel: &str, payload: Vec<u8>) -> usize {
        let map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = map.get(&(tenant, channel.to_string())) else {
            return 0;
        };
        tx.send(PubSubMessage {
            channel: channel.to_string(),
            payload,
        })
        .unwrap_or(0)
    }
}
