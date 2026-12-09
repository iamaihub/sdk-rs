use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

// ── Scan ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_ids: Option<Vec<String>>,
    #[serde(rename = "txHash", skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
}

/// Present in [`ScanResult::ofac`] when the address is on the OFAC SDN list.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfacMatch {
    pub name:            String,
    pub program:         String,
    pub chain_code:      String,
    /// `"direct"` = scanned address itself; `"counterparty"` = 1-hop tx partner.
    #[serde(rename = "type")]
    pub match_type:      String,
    pub matched_address: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub result: Option<bool>,
    pub brain_key: Option<String>,
    pub free_scans_left: Option<u32>,
    pub source: Option<String>,
    pub count: Option<u32>,
    /// Set when the address (or a direct counterparty) is on the OFAC SDN list.
    pub ofac: Option<OfacMatch>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkScanResult {
    pub job_id: String,
    pub status: JobStatusCode,
    pub total: u32,
    pub poll_url: String,
    pub free_scans_left: Option<u32>,
}

// ── Jobs ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobStatusCode {
    Queued,
    Processing,
    Done,
    Error,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResultItem {
    pub input: String,
    pub result: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobStatus {
    pub job_id: String,
    pub status: JobStatusCode,
    pub total: u32,
    pub done: u32,
    pub percent: f32,
    pub results: Vec<ScanResultItem>,
    pub errors: Vec<String>,
    pub created_at: String,
    pub completed_at: Option<String>,
}

impl JobStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self.status, JobStatusCode::Done | JobStatusCode::Error)
    }
}

// ── Brain verdict ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct BrainVerdict {
    pub status: String,
    /// `"HUMAN"` | `"AI"` | `"UNCERTAIN"` — `None` while pending.
    pub verdict: Option<String>,
    pub confidence: Option<f32>,
    pub signals: Option<HashMap<String, f32>>,
    pub reasoning: Option<String>,
}

/// Options for [`DAIClient::poll_brain_verdict`].
#[derive(Debug, Clone)]
pub struct BrainPollOptions {
    /// Delay between verdict checks. Default: 1.5 s.
    pub interval: Duration,
    /// Maximum total wait time. Default: 30 s.
    pub timeout: Duration,
}

impl Default for BrainPollOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(1_500),
            timeout:  Duration::from_secs(30),
        }
    }
}

/// Combined result of [`DAIClient::scan_and_verdict`].
#[derive(Debug, Clone)]
pub struct ScanWithVerdict {
    pub scan:    ScanResult,
    pub verdict: BrainVerdict,
}

// ── Methods ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Method {
    pub id: String,
    #[serde(rename = "type")]
    pub method_type: String,
    pub description: String,
    pub address: Option<String>,
    pub method: Option<String>,
    pub score: f64,
    pub vote_count: Option<u32>,
    pub chain_id: Option<String>,
}

// ── Natural language jobs ──────────────────────────────────────────────────

/// Options for submitting a natural language job.
#[derive(Debug, Clone, Default)]
pub struct AskOptions {
    /// Budget in DAI (e.g. 0.5 = 0.5 DAI). Required for skill jobs.
    pub budget: f64,
    /// Wallet address to charge from. Required when budget > 0.
    pub wallet_address: Option<String>,
    /// PKCS8 PEM Ed25519 private key used to sign the fee payment. Required
    /// when `budget > 0` — skill jobs always require a fee, and the node
    /// rejects the job outright without a valid signed payment proof.
    pub private_key_pem: Option<String>,
}

impl AskOptions {
    pub fn new(budget: f64) -> Self {
        Self { budget, wallet_address: None, private_key_pem: None }
    }

    pub fn wallet(mut self, addr: impl Into<String>) -> Self {
        self.wallet_address = Some(addr.into());
        self
    }

    pub fn private_key(mut self, pem: impl Into<String>) -> Self {
        self.private_key_pem = Some(pem.into());
        self
    }
}

/// Max attachment size accepted by the miner (1 MB).
pub const MAX_ATTACHMENT_BYTES: usize = 1 * 1024 * 1024;

/// One file attachment for chat/compute (≤1 MB on the miner).
/// Prefer `data_url` for images and `content` for text.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatAttachment {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_url: Option<String>,
}

impl ChatAttachment {
    pub fn text(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mime: Some("text/plain".into()),
            content: Some(content.into()),
            content_base64: None,
            data_url: None,
        }
    }

    pub fn data_url(name: impl Into<String>, data_url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mime: None,
            content: None,
            content_base64: None,
            data_url: Some(data_url.into()),
        }
    }
}

// ── Fee estimation ────────────────────────────────────────────────────────────

/// What to estimate — the same fields a job or chat request carries. Build with
/// [`EstimateRequest::new`] (a prompt) and the setters; every other field is optional.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateRequest {
    /// `"compute"` (default, a paid job), `"chat"` (OpenAI-style `messages`) or `"skill"`.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The job prompt (or the question, for a skill job).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// OpenAI-style messages for `type: "chat"` (use this OR `prompt`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messages: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<serde_json::Value>>,
    /// Text is inlined and measured; images are not billed by the node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<ChatAttachment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_id: Option<String>,
    /// MCP tool names (`server__tool`) to run in a cascade.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp: Option<Vec<String>>,
    /// An installed Hugging Face dataset id — the rows the job would inject are measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    /// Fee currency ticker; omit for DAI. Non-DAI fees are quoted off the live P2P book.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// Output tokens to reserve. A positive integer up to 4096.
    /// Omitted, generation stops at 512.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// Rejected when larger than the loaded per-slot context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_tokens: Option<u32>,
    /// Stored program id. The node appends it to the compute prompt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    /// `Some(false)` skips skill/cascade routing, as on a job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Defaults to the client's `wallet_address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester_address: Option<String>,
    /// The `/job` payload address, if any (it sets the job fee floor).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

impl EstimateRequest {
    /// Estimate a compute job with this prompt.
    pub fn new(prompt: impl Into<String>) -> Self {
        Self { prompt: Some(prompt.into()), ..Default::default() }
    }

    /// Estimate an OpenAI-style chat request (`type: "chat"`).
    pub fn chat(messages: Vec<serde_json::Value>) -> Self {
        Self { kind: Some("chat".into()), messages: Some(messages), ..Default::default() }
    }

    /// Estimate a skill job (`type: "skill"`); add a question with [`prompt`](Self::prompt).
    pub fn skill_job(skill_id: impl Into<String>) -> Self {
        Self { kind: Some("skill".into()), skill_id: Some(skill_id.into()), ..Default::default() }
    }

    pub fn prompt(mut self, p: impl Into<String>) -> Self { self.prompt = Some(p.into()); self }
    pub fn history(mut self, h: Vec<serde_json::Value>) -> Self { self.history = Some(h); self }
    pub fn attachments(mut self, a: Vec<ChatAttachment>) -> Self { self.attachments = Some(a); self }
    pub fn skill_id(mut self, id: impl Into<String>) -> Self { self.skill_id = Some(id.into()); self }
    pub fn mcp(mut self, tools: Vec<String>) -> Self { self.mcp = Some(tools); self }
    pub fn dataset(mut self, id: impl Into<String>) -> Self { self.dataset = Some(id.into()); self }
    pub fn currency(mut self, c: impl Into<String>) -> Self { self.currency = Some(c.into()); self }
    pub fn max_output_tokens(mut self, n: u32) -> Self { self.max_output_tokens = Some(n); self }
    pub fn context_tokens(mut self, n: u32) -> Self { self.context_tokens = Some(n); self }
    pub fn program_id(mut self, id: impl Into<String>) -> Self { self.program_id = Some(id.into()); self }
    pub fn route(mut self, r: bool) -> Self { self.route = Some(r); self }
    pub fn model(mut self, m: impl Into<String>) -> Self { self.model = Some(m.into()); self }
    pub fn requester_address(mut self, a: impl Into<String>) -> Self { self.requester_address = Some(a.into()); self }
    pub fn address(mut self, a: impl Into<String>) -> Self { self.address = Some(a.into()); self }
}

/// Inclusive token bounds. `min == max` when the size is measured exactly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct TokenRange {
    #[serde(default)]
    pub min: u64,
    #[serde(default)]
    pub max: u64,
}

/// One contributor to the prompt, tagged by how well its size is known.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateBreakdownItem {
    pub id: String,
    pub kind: String,
    #[serde(rename = "ref")]
    pub reference: Option<String>,
    pub tokens: TokenRange,
    /// `"measured"` (counted exactly), `"bounded"` (capped by the executing code) or `"assumed"`.
    pub basis: String,
    pub note: Option<String>,
}

/// One model call the pipeline makes.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateCall {
    pub purpose: String,
    pub prompt_tokens: TokenRange,
    pub output_tokens: TokenRange,
    pub basis: Option<String>,
    pub note: Option<String>,
}

/// A fee in one currency. `raw` is `None` when `unavailable` (nothing quotes that pair).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeeQuote {
    pub tokens: u64,
    /// Raw units of `currency` (μDAI for DAI).
    pub raw: Option<u64>,
    #[serde(default)]
    pub currency: String,
    /// The endpoint whose floor this is (set on `minimum`).
    pub gate: Option<String>,
    pub gas_price: Option<f64>,
    pub source: Option<String>,
    pub via: Option<String>,
    pub display: Option<f64>,
    #[serde(default)]
    pub unavailable: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EstimateDaiFees {
    pub minimum: FeeQuote,
    pub recommended: FeeQuote,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EstimateFees {
    pub currency: String,
    /// The lowest fee the node accepts — bids below it are rejected.
    pub minimum: FeeQuote,
    /// Covers the pipeline's worst case (never below `minimum`). Escrow this.
    pub recommended: FeeQuote,
    /// DAI figures, present when `currency` is not DAI.
    pub dai: Option<EstimateDaiFees>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateTask {
    pub id: String,
    pub kind: String,
    pub skill_id: Option<String>,
    pub tool: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateRoute {
    /// `"direct"`, `"routed-skill"`, `"cascade"` or `"skill-job"`.
    pub mode: String,
    /// True when the plan comes from the deterministic router; the live model-planner may differ.
    #[serde(default)]
    pub predicted: bool,
    pub reason: Option<String>,
    pub skill_id: Option<String>,
    pub tasks: Option<Vec<EstimateTask>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateTokens {
    pub prompt: TokenRange,
    pub output: TokenRange,
    pub skill_compute: TokenRange,
    pub total: TokenRange,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputCap {
    #[serde(default)]
    pub budget_cap_applies: bool,
    pub tokens: Option<u64>,
    pub note: Option<String>,
}

/// Reply from [`crate::DAIClient::estimate`] (`POST /api/estimate`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateResult {
    #[serde(rename = "type")]
    pub kind: String,
    /// `"job"` (POST /job) or `"chat"` (/v1, /openai/v1) — decides which minimum applies.
    pub target: String,
    pub model: String,
    pub currency: String,
    pub gas_price: f64,
    pub route: EstimateRoute,
    pub tokens: EstimateTokens,
    pub calls: Vec<EstimateCall>,
    pub breakdown: Vec<EstimateBreakdownItem>,
    pub fees: EstimateFees,
    pub output_cap: OutputCap,
    pub warnings: Vec<String>,
}

/// Options for free-form chat (`POST /chat/ask`).
#[derive(Debug, Clone, Default)]
pub struct ChatOptions {
    pub history: Option<Vec<serde_json::Value>>,
    pub model: Option<String>,
    /// Private (default true): local LLM only.
    pub private: bool,
    pub attachments: Option<Vec<ChatAttachment>>,
    /// Force a dataset after approving a 412 HF_DATASET_DOWNLOAD_REQUIRED.
    pub dataset_id: Option<String>,
    pub requester_address: Option<String>,
}

impl ChatOptions {
    pub fn new() -> Self {
        Self { private: true, ..Default::default() }
    }

    pub fn model(mut self, m: impl Into<String>) -> Self {
        self.model = Some(m.into());
        self
    }

    pub fn private(mut self, p: bool) -> Self {
        self.private = p;
        self
    }

    pub fn attachments(mut self, a: Vec<ChatAttachment>) -> Self {
        self.attachments = Some(a);
        self
    }

    pub fn dataset_id(mut self, id: impl Into<String>) -> Self {
        self.dataset_id = Some(id.into());
        self
    }
}

/// Reply from [`crate::DAIClient::chat`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatResult {
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub message: String,
    pub skill: Option<String>,
    pub skill_id: Option<String>,
    #[serde(default)]
    pub cascade: bool,
    #[serde(default)]
    pub tasks: bool,
    pub jobs: Option<serde_json::Value>,
    pub dataset: Option<String>,
    pub dataset_id: Option<String>,
    #[serde(rename = "_fromPeer", default)]
    pub from_peer: bool,
    #[serde(rename = "_fromProvider")]
    pub from_provider: Option<String>,
    #[serde(default)]
    pub from_chain_history: bool,
    pub error: Option<String>,
    pub code: Option<String>,
}

/// Exec runner spec. The node runs it outside the JavaScript skill sandbox.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecSpec {
    pub lang: String,
    pub entry: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
}

/// Options for submitting a paid compute job (user-specified model + dataset).
#[derive(Debug, Clone)]
pub struct ComputeOptions {
    /// Which model to run, e.g. "qwen3-1.7b", "qwen3vl-2b".
    pub model: String,
    /// Optional Hugging Face dataset id to ground the answer in (must be installed on the node).
    pub dataset: Option<String>,
    /// Fee in DAI (e.g. 0.5 = 0.5 DAI). Required — compute jobs are never free.
    pub budget: f64,
    /// Wallet address paying the fee.
    pub wallet_address: String,
    /// PKCS8 PEM Ed25519 private key used to sign the fee payment.
    pub private_key_pem: String,
    /// Optional explicit job id. Auto-generated if omitted.
    pub job_id: Option<String>,
    pub history: Option<Vec<serde_json::Value>>,
    pub attachments: Option<Vec<ChatAttachment>>,
    /// When `Some(false)`, skip skill/task-cascade auto-routing on the miner.
    pub route: Option<bool>,
    pub exec: Option<ExecSpec>,
    /// A positive integer up to 4096. Omitted, generation stops at 512.
    pub max_output_tokens: Option<u32>,
    /// Rejected when larger than the loaded per-slot context.
    pub context_tokens: Option<u32>,
    /// Stored program id. The node appends it to the compute prompt.
    pub program_id: Option<String>,
}

impl ComputeOptions {
    pub fn new(
        model: impl Into<String>,
        budget: f64,
        wallet_address: impl Into<String>,
        private_key_pem: impl Into<String>,
    ) -> Self {
        Self {
            model: model.into(),
            dataset: None,
            budget,
            wallet_address: wallet_address.into(),
            private_key_pem: private_key_pem.into(),
            job_id: None,
            history: None,
            attachments: None,
            route: None,
            exec: None,
            max_output_tokens: None,
            context_tokens: None,
            program_id: None,
        }
    }

    pub fn dataset(mut self, dataset: impl Into<String>) -> Self {
        self.dataset = Some(dataset.into());
        self
    }

    pub fn attachments(mut self, a: Vec<ChatAttachment>) -> Self {
        self.attachments = Some(a);
        self
    }

    pub fn route(mut self, route: bool) -> Self {
        self.route = Some(route);
        self
    }

    pub fn exec(mut self, exec: ExecSpec) -> Self {
        self.exec = Some(exec);
        self
    }

    pub fn max_output_tokens(mut self, n: u32) -> Self {
        self.max_output_tokens = Some(n);
        self
    }

    pub fn context_tokens(mut self, n: u32) -> Self {
        self.context_tokens = Some(n);
        self
    }

    pub fn program_id(mut self, id: impl Into<String>) -> Self {
        self.program_id = Some(id.into());
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HfDatasetListResult {
    #[serde(default)]
    pub datasets: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatusResult {
    #[serde(default)]
    pub servers: Vec<serde_json::Value>,
    #[serde(default)]
    pub tools: Vec<serde_json::Value>,
}

/// Reference returned immediately after submitting a job.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskJobRef {
    pub job_id: String,
    pub status: String,
    pub status_url: Option<String>,
    pub result_url: Option<String>,
    pub message: Option<String>,
}

/// Lightweight status snapshot for a natural language job.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskJobStatus {
    pub job_id: String,
    /// `"queued"` | `"computing"` | `"done"` | `"error"`
    pub status: String,
    pub error: Option<String>,
    pub updated_at: Option<String>,
}

#[doc(hidden)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskJobResultRaw {
    pub job_id: String,
    pub status: Option<String>,
    pub profile: Option<AskJobProfile>,
    pub error: Option<String>,
}

#[doc(hidden)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskJobProfile {
    pub skill_output: Option<serde_json::Value>,
    pub compute_output: Option<serde_json::Value>,
    pub nl_response: Option<String>,
    pub skill_id: Option<String>,
    pub tokens_used: Option<u32>,
    /// Sealed reply (`profile.replyCipher`). Set on public jobs; `compute_output` is then null.
    #[serde(default)]
    pub reply_cipher: Option<serde_json::Value>,
    #[serde(default)]
    pub encrypted: Option<bool>,
}

/// Final result returned after a natural language job completes.
#[derive(Debug, Clone)]
pub struct AskJobResult {
    pub job_id: String,
    pub status: String,
    /// Raw skill or compute output. Shape is skill-dependent.
    pub output: Option<serde_json::Value>,
    /// Natural language answer generated by the miner's LLM.
    /// Present when the job payload included a `question` field.
    pub nl_response: Option<String>,
    pub skill_id: Option<String>,
    pub tokens_used: Option<u32>,
    /// True when the reply is sealed in `reply_cipher` and `output` is empty.
    pub encrypted: bool,
    /// `profile.replyCipher`. Open with the requester X25519 key.
    pub reply_cipher: Option<serde_json::Value>,
    pub error: Option<String>,
}

impl From<AskJobResultRaw> for AskJobResult {
    fn from(r: AskJobResultRaw) -> Self {
        let profile = r.profile.as_ref();
        let output = profile
            .and_then(|p| p.skill_output.clone())
            .or_else(|| profile.and_then(|p| p.compute_output.clone()));
        let nl = profile
            .and_then(|p| p.nl_response.clone())
            .or_else(|| {
                profile.and_then(|p| {
                    p.compute_output
                        .as_ref()
                        .and_then(|v| v.as_str().map(str::to_owned))
                })
            });
        let reply_cipher = profile.and_then(|p| p.reply_cipher.clone());
        let encrypted = reply_cipher.is_some() && output.is_none()
            || profile.and_then(|p| p.encrypted).unwrap_or(false);
        Self {
            status:      r.status.unwrap_or_else(|| if r.error.is_some() { "error".into() } else { "done".into() }),
            output,
            nl_response: nl,
            skill_id:    profile.and_then(|p| p.skill_id.clone()),
            tokens_used: profile.and_then(|p| p.tokens_used),
            encrypted,
            reply_cipher,
            error:       r.error,
            job_id:      r.job_id,
        }
    }
}

// ── Node info ──────────────────────────────────────────────────────────────

/// Metadata about a DAI miner node.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeInfo {
    pub status: String,
    pub node_id: Option<String>,
    pub version: Option<String>,
    pub wallet: Option<String>,
    pub reputation: Option<f64>,
    pub uptime: Option<u64>,
    pub peers: Option<u32>,
}

// ── Skills ─────────────────────────────────────────────────────────────────

/// A skill available on the network.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Skill {
    pub id: String,
    pub version: Option<String>,
    pub description: Option<String>,
    pub triggers: Option<Vec<String>>,
    pub fee_min: Option<u64>,
}

// ── Wallet / blockchain ────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct WalletBalance {
    pub address: String,
    /// Balance in μDAI (1 DAI = 1_000_000_000 μDAI).
    pub balance: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountNonce {
    pub address: String,
    pub nonce: i64,
    #[serde(default)]
    pub pending_nonce: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxHistoryEntry {
    pub height: i64,
    pub delta: i64,
    pub tx_hash: String,
    pub ts: i64,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TxHistoryResult {
    pub address: String,
    pub entries: Vec<TxHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DAITx {
    pub from: String,
    pub to: String,
    /// Amount in μDAI.
    pub amount: i64,
    pub fee: i64,
    pub nonce: i64,
    pub timestamp: i64,
    pub memo: String,
    /// OpenAPI 3 instruction. `None` leaves the historical hash unchanged.
    /// `null` on the wire is the same as absent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub openapi: Option<serde_json::Value>,
    /// Asset ticker (aiGEL, aiKGS, …). `None` for DAI — never serialized as "DAI".
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub currency: Option<String>,
    #[serde(rename = "txHash", skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(rename = "signingPublicKey", skip_serializing_if = "Option::is_none")]
    pub signing_public_key: Option<String>,
    /// Raw ML-DSA-65 public key, base64 (1952 bytes). Present on hybrid spends.
    #[serde(rename = "mldsaPublicKey", skip_serializing_if = "Option::is_none", default)]
    pub mldsa_public_key: Option<String>,
    /// Raw ML-DSA-65 signature, base64 (3309 bytes), over the same tx hash.
    #[serde(rename = "mldsaSignature", skip_serializing_if = "Option::is_none", default)]
    pub mldsa_signature: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxSubmitResult {
    pub ok: bool,
    pub tx_hash: String,
    pub queue_size: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingTxResult {
    pub txs: Vec<serde_json::Value>,
    pub count: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MinerInfo {
    pub miner_address: String,
    pub gas_price: i64,
    pub model: String,
    pub queue_length: i64,
    pub reputation: f64,
}

#[derive(Debug, Clone)]
pub struct KeyPair {
    /// PKCS8 PEM private key. Keep secret.
    pub signing_private_key: String,
    /// SPKI PEM public key. Register with the node via `register_signing_key()`.
    pub signing_public_key: String,
    /// Canonical `dai…` address derived from `signing_public_key`.
    pub address: String,
}
