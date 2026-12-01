//! OpenAI / Codex native pass-through adapter (stub until v0.2).

use switchgear_core::ProviderKind;

/// Placeholder adapter for OpenAI / Codex accounts. Every operation returns
/// `ProviderError::Unsupported("provider adapter scheduled for v0.2")`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenAiProvider;

crate::v02_stub_adapter!(OpenAiProvider, ProviderKind::OpenAi);
