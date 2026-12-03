//! Lookup table from [`ProviderKind`] to its adapter.

use crate::{AnthropicProvider, GeminiProvider, OpenAiProvider, XaiProvider};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use switchgear_core::{ProviderAdapter, ProviderError, ProviderKind, ProvidersConfig};

/// Holds one shared adapter per provider kind.
#[derive(Clone, Default)]
pub struct ProviderRegistry {
    adapters: BTreeMap<ProviderKind, Arc<dyn ProviderAdapter>>,
}

impl ProviderRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Anthropic (v0.1) with default config, plus the v0.2 stubs for OpenAI, Gemini and xAI.
    pub fn default_registry() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(AnthropicProvider::default()));
        registry.register(Arc::new(OpenAiProvider));
        registry.register(Arc::new(GeminiProvider));
        registry.register(Arc::new(XaiProvider));
        registry
    }

    /// Builds a registry configured from `[providers]` (plus env var fallbacks).
    pub fn from_config(cfg: &ProvidersConfig) -> Result<Self, ProviderError> {
        let mut registry = Self::new();
        registry.register(Arc::new(AnthropicProvider::from_config(&cfg.anthropic)?));
        registry.register(Arc::new(OpenAiProvider));
        registry.register(Arc::new(GeminiProvider));
        registry.register(Arc::new(XaiProvider));
        Ok(registry)
    }

    /// Registers `adapter` under its own [`ProviderAdapter::kind`], returning the adapter it replaced.
    pub fn register(
        &mut self,
        adapter: Arc<dyn ProviderAdapter>,
    ) -> Option<Arc<dyn ProviderAdapter>> {
        self.adapters.insert(adapter.kind(), adapter)
    }

    /// Builder-style [`register`](Self::register).
    pub fn with(mut self, adapter: Arc<dyn ProviderAdapter>) -> Self {
        self.register(adapter);
        self
    }

    pub fn get(&self, kind: ProviderKind) -> Option<Arc<dyn ProviderAdapter>> {
        self.adapters.get(&kind).cloned()
    }

    /// Like [`get`](Self::get), but a missing adapter is a `ProviderError::Unsupported`.
    pub fn require(&self, kind: ProviderKind) -> Result<Arc<dyn ProviderAdapter>, ProviderError> {
        self.get(kind).ok_or_else(|| {
            ProviderError::Unsupported(format!("no adapter registered for provider {kind}"))
        })
    }

    pub fn contains(&self, kind: ProviderKind) -> bool {
        self.adapters.contains_key(&kind)
    }

    /// Registered kinds in stable order.
    pub fn kinds(&self) -> impl Iterator<Item = ProviderKind> + '_ {
        self.adapters.keys().copied()
    }

    pub fn len(&self) -> usize {
        self.adapters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }
}

impl fmt::Debug for ProviderRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderRegistry")
            .field("kinds", &self.adapters.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Shorthand for [`ProviderRegistry::default_registry`].
pub fn default_registry() -> ProviderRegistry {
    ProviderRegistry::default_registry()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SCHEDULED_FOR_V02;
    use switchgear_core::{AccountCredentials, ProxyRequest, SecretString};

    #[test]
    fn default_registry_has_all_four_providers() {
        let registry = default_registry();
        assert_eq!(
            registry.kinds().collect::<Vec<_>>(),
            vec![
                ProviderKind::Anthropic,
                ProviderKind::OpenAi,
                ProviderKind::Gemini,
                ProviderKind::Xai
            ]
        );
        for kind in registry.kinds() {
            assert_eq!(registry.require(kind).unwrap().kind(), kind);
        }
        assert!(format!("{registry:?}").contains("Anthropic"));
    }

    #[test]
    fn empty_registry_reports_missing_adapter() {
        let registry = ProviderRegistry::new();
        assert!(registry.is_empty());
        let err = registry.require(ProviderKind::Anthropic).err().unwrap();
        assert!(matches!(err, ProviderError::Unsupported(_)));
        let registry = registry.with(Arc::new(XaiProvider));
        assert_eq!(registry.len(), 1);
        assert!(registry.contains(ProviderKind::Xai));
    }

    #[tokio::test]
    async fn v02_stubs_refuse_cleanly() {
        let registry = default_registry();
        let creds = AccountCredentials::ApiKey(SecretString::new("test-key"));
        for kind in [
            ProviderKind::OpenAi,
            ProviderKind::Gemini,
            ProviderKind::Xai,
        ] {
            let adapter = registry.get(kind).unwrap();
            assert!(
                adapter
                    .parse_quota_headers(&http::HeaderMap::new(), None)
                    .is_none()
            );
            let req = ProxyRequest {
                method: http::Method::POST,
                path_and_query: "/v1/chat/completions".into(),
                headers: http::HeaderMap::new(),
                body: bytes::Bytes::new(),
                model: None,
                base_url: None,
            };
            let errors = [
                adapter.proxy_request(&creds, req).await.err().unwrap(),
                adapter.poll_quota(&creds).await.err().unwrap(),
                adapter.list_models(&creds).await.err().unwrap(),
            ];
            for err in errors {
                match err {
                    ProviderError::Unsupported(msg) => assert_eq!(msg, SCHEDULED_FOR_V02),
                    other => panic!("unexpected error {other:?}"),
                }
                // Not a failover condition: retrying another account of the same kind can't help.
            }
            assert!(!crate::scheduled_for_v02().is_retryable_failover());
        }
    }
}
