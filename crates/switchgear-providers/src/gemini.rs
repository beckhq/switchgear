//! Google Gemini native pass-through adapter (stub until v0.2).

use switchgear_core::ProviderKind;

/// Placeholder adapter for Gemini accounts. Every operation returns
/// `ProviderError::Unsupported("provider adapter scheduled for v0.2")`.
#[derive(Debug, Clone, Copy, Default)]
pub struct GeminiProvider;

crate::v02_stub_adapter!(GeminiProvider, ProviderKind::Gemini);
