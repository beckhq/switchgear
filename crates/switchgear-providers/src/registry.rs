//! Lookup table from [`ProviderKind`] to its adapter.

use crate::{
    AnthropicProvider, GeminiProvider, OpenAiCompatProvider, OpenAiProvider, OpenRouterProvider,
    TypesafeProvider, VercelProvider, XaiProvider,
};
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

    /// Registers all 8 built-in providers with default configuration.
    pub fn default_registry() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(AnthropicProvider::default()));
        registry.register(Arc::new(OpenAiProvider::default()));
        registry.register(Arc::new(GeminiProvider::default()));
        registry.register(Arc::new(XaiProvider::default()));
        registry.register(Arc::new(OpenRouterProvider::default()));
        registry.register(Arc::new(VercelProvider::default()));
        registry.register(Arc::new(TypesafeProvider::default()));
        registry.register(Arc::new(OpenAiCompatProvider::default()));
        registry
    }

    /// Builds a registry configured from `[providers]` (plus env var fallbacks).
    pub fn from_config(cfg: &ProvidersConfig) -> Result<Self, ProviderError> {
        let mut registry = Self::new();
        registry.register(Arc::new(AnthropicProvider::from_config(&cfg.anthropic)?));
        registry.register(Arc::new(OpenAiProvider::from_config(&cfg.openai)?));
        registry.register(Arc::new(GeminiProvider::from_config(&cfg.gemini)?));
        registry.register(Arc::new(XaiProvider::from_config(&cfg.xai)?));
        registry.register(Arc::new(OpenRouterProvider::from_config(&cfg.openrouter)?));
        registry.register(Arc::new(VercelProvider::from_config(&cfg.vercel)?));
        registry.register(Arc::new(TypesafeProvider::from_config(&cfg.typesafe)?));
        registry.register(Arc::new(OpenAiCompatProvider::from_config(
            &cfg.openai_compat,
        )?));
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
    use switchgear_core::{
        AccountCredentials, OpenAiProviderConfig, SecretString, UpstreamProviderConfig,
    };

    #[test]
    fn default_registry_has_all_eight_providers() {
        let registry = default_registry();
        assert_eq!(registry.len(), 8);
        assert_eq!(
            registry.kinds().collect::<Vec<_>>(),
            vec![
                ProviderKind::Anthropic,
                ProviderKind::OpenAi,
                ProviderKind::Gemini,
                ProviderKind::Xai,
                ProviderKind::OpenRouter,
                ProviderKind::Vercel,
                ProviderKind::Typesafe,
                ProviderKind::OpenAiCompat,
            ]
        );
        for kind in registry.kinds() {
            assert_eq!(registry.require(kind).unwrap().kind(), kind);
        }
        assert!(format!("{registry:?}").contains("Anthropic"));
        assert!(format!("{registry:?}").contains("Typesafe"));
    }

    #[test]
    fn from_config_registers_all_eight_providers_with_custom_base_urls() {
        let cfg = ProvidersConfig {
            openai: OpenAiProviderConfig {
                base_url: Some("https://openai.example.test".into()),
                ..Default::default()
            },
            openrouter: UpstreamProviderConfig {
                base_url: Some("https://openrouter.example.test/api/v1".into()),
            },
            typesafe: UpstreamProviderConfig {
                base_url: Some("https://jev.example.test".into()),
            },
            openai_compat: UpstreamProviderConfig {
                base_url: Some("http://127.0.0.1:8000/v1".into()),
            },
            ..Default::default()
        };

        let registry = ProviderRegistry::from_config(&cfg).unwrap();
        assert_eq!(registry.len(), 8);
        for kind in [
            ProviderKind::Anthropic,
            ProviderKind::OpenAi,
            ProviderKind::Gemini,
            ProviderKind::Xai,
            ProviderKind::OpenRouter,
            ProviderKind::Vercel,
            ProviderKind::Typesafe,
            ProviderKind::OpenAiCompat,
        ] {
            assert!(registry.contains(kind));
        }

        // Invalid base URL scheme is rejected cleanly.
        let bad = ProvidersConfig {
            openai: OpenAiProviderConfig {
                base_url: Some("ftp://invalid.example.test".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            ProviderRegistry::from_config(&bad),
            Err(ProviderError::Unsupported(_))
        ));
    }

    #[test]
    fn empty_registry_reports_missing_adapter() {
        let registry = ProviderRegistry::new();
        assert!(registry.is_empty());
        let err = registry.require(ProviderKind::Anthropic).err().unwrap();
        assert!(matches!(err, ProviderError::Unsupported(_)));
        let registry = registry.with(Arc::new(XaiProvider::default()));
        assert_eq!(registry.len(), 1);
        assert!(registry.contains(ProviderKind::Xai));
    }

    #[tokio::test]
    async fn api_key_providers_report_unsupported_for_poll_quota() {
        let registry = default_registry();
        let creds = AccountCredentials::ApiKey(SecretString::new("test-key"));
        for kind in [
            ProviderKind::OpenAi,
            ProviderKind::Gemini,
            ProviderKind::Xai,
            ProviderKind::OpenRouter,
            ProviderKind::Vercel,
            ProviderKind::Typesafe,
            ProviderKind::OpenAiCompat,
        ] {
            let adapter = registry.require(kind).unwrap();
            let err = adapter.poll_quota(&creds).await.err().unwrap();
            assert!(matches!(err, ProviderError::Unsupported(_)));
            assert!(!err.is_retryable_failover());
        }
    }
}
