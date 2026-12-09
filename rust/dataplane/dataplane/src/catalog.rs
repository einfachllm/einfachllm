//! The curated provider catalog shown read-only in the admin UI.
//!
//! A reference, not configuration: adding a provider means saving it in the
//! provider form (a database record) or, on a first start, seeding the
//! equivalent `routing.providers` entry into YAML. The entries and their
//! rendered snippets come from the gateway's `PROVIDER_CATALOG`, so the two
//! lists cannot drift by transcription.

pub struct CatalogProvider {
    pub id: &'static str,
    pub name: &'static str,
    pub country: &'static str,
    pub region: &'static str,
    pub base_url: &'static str,
    pub note: &'static str,
    /// The ready-to-paste `providers.yaml` entry.
    pub snippet: &'static str,
}

pub const PROVIDER_CATALOG: &[CatalogProvider] = &[
    CatalogProvider {
        id: "ollama",
        name: "Ollama (self-hosted)",
        country: "On-prem 🏠",
        region: "local",
        base_url: "http://ollama:11434",
        note: "Local GPUs. region: local — never leaves your hardware. No api_key.",
        snippet: "  - id: ollama\n    type: local\n    region: local\n    base_url: http://ollama:11434",
    },
    CatalogProvider {
        id: "vllm",
        name: "vLLM (self-hosted)",
        country: "On-prem 🏠",
        region: "local",
        base_url: "http://vllm:8000",
        note: "Self-hosted OpenAI-compatible server. region: local.",
        snippet: "  - id: vllm\n    type: local\n    region: local\n    base_url: http://vllm:8000",
    },
    CatalogProvider {
        id: "custom",
        name: "Custom (OpenAI-compatible)",
        country: "Anywhere 🌍",
        region: "unassigned",
        base_url: "https://llm.example.com",
        note: "Any OpenAI-compatible endpoint: host base URL without /v1, and set region to where it actually runs (local, eu, north_america, south_america, asia, oceania or africa). Unassigned, it serves nobody.",
        snippet: "  - id: custom\n    type: cloud\n    region: unassigned\n    base_url: https://llm.example.com\n    api_key: ${CUSTOM_API_KEY}",
    },
];
