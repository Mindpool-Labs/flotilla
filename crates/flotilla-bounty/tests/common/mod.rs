#![allow(dead_code)]

use std::sync::Arc;

use flotilla_bounty::api::{
    ClaimTask, FinalizeTask, PublishTask, RegisterCampaign, RegisterContributor,
    SignedSkillCredential, SubmitArtifact,
};
use flotilla_bounty::request::{
    campaign_subject, submit_subject, BountyRequest, ACTION_CLAIM, ACTION_REGISTER_CAMPAIGN,
    ACTION_REGISTER_CONTRIBUTOR, ACTION_SUBMIT,
};
use flotilla_bounty::{
    BountyConfig, BountyService, ManualClock, MockVerifier, ServiceParts, VerifierRunner,
};
use flotilla_protocol::bounty::{campaign_hash, task_hash, SkillCredential, TaskAuthorization};
use flotilla_settlement_core::{keccak256, sha256, Address, Bytes32, SigningKey};

pub const CHAIN_ID: u64 = 31_337;
pub const VAULT: Address = [0x5b; 20];
pub const VERIFIER: Bytes32 = [0x7e; 32];
pub const GATE: Bytes32 = [0x6a; 32];
pub const FEE_ADDRESS: Address = [0xfe; 20];
pub const T0: u64 = 1_800_000_000;
pub const WINDOW: u64 = 7_200;
pub const TOKEN: &str = "operator-token-for-tests";

pub fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&keccak256(label.as_bytes())).unwrap()
}

pub struct Harness {
    pub svc: Arc<BountyService>,
    pub clock: Arc<ManualClock>,
    pub sponsor: SigningKey,
    pub issuer: SigningKey,
    pub attestor: SigningKey,
    pub dir: tempfile::TempDir,
}

impl Harness {
    pub fn new() -> Self {
        Self::with(|_| {})
    }

    pub fn with(edit: impl FnOnce(&mut BountyConfig)) -> Self {
        Self::with_runner(edit, Arc::new(MockVerifier::new(VERIFIER)))
    }

    pub fn config(dir: &std::path::Path) -> BountyConfig {
        let mut config = BountyConfig::new(CHAIN_ID, VAULT, dir.join("bundles"));
        config.fee_bps = 500;
        config.fee_address = FEE_ADDRESS;
        config.holdback_bps = 2_000;
        config.holdback_window_secs = WINDOW;
        config.skill_issuer = Some(key("issuer").address());
        config.max_active_leases = 2;
        config
    }

    pub fn parts(clock: Arc<ManualClock>, runner: Arc<dyn VerifierRunner>) -> ServiceParts {
        ServiceParts {
            coordinator: key("coordinator"),
            attestor: Some(key("attestor")),
            operator_token: TOKEN.into(),
            runner,
            clock,
        }
    }

    pub fn with_runner(
        edit: impl FnOnce(&mut BountyConfig),
        runner: Arc<dyn VerifierRunner>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let issuer = key("issuer");
        let mut config = Self::config(dir.path());
        edit(&mut config);
        let clock = Arc::new(ManualClock::new(T0));
        let attestor = key("attestor");
        let svc = BountyService::open(
            config,
            &dir.path().join("ledger.sqlite3"),
            Self::parts(clock.clone(), runner),
        )
        .unwrap();
        Self {
            svc: Arc::new(svc),
            clock,
            sponsor: key("sponsor"),
            issuer,
            attestor,
            dir,
        }
    }

    pub fn now(&self) -> u64 {
        flotilla_bounty::Clock::now(self.clock.as_ref())
    }

    pub fn campaign_hash(&self, id: &str) -> Bytes32 {
        campaign_hash(&self.sponsor.address(), id)
    }

    pub fn task_hash(&self, campaign: &str, task: &str) -> Bytes32 {
        task_hash(&self.campaign_hash(campaign), task)
    }

    pub fn register_campaign(
        &self,
        id: &str,
        gate: Option<Bytes32>,
        max_leases: u64,
    ) -> RegisterCampaign {
        self.register_campaign_as(&self.sponsor, id, gate, max_leases)
    }

    pub fn register_campaign_as(
        &self,
        sponsor: &SigningKey,
        id: &str,
        gate: Option<Bytes32>,
        max_leases: u64,
    ) -> RegisterCampaign {
        let cfg = self.svc.config();
        let request = BountyRequest {
            signer: sponsor.address(),
            action: ACTION_REGISTER_CAMPAIGN,
            subject: campaign_subject(
                &campaign_hash(&sponsor.address(), id),
                cfg.fee_bps,
                cfg.holdback_bps,
                cfg.holdback_window_secs,
                gate,
                max_leases,
            ),
            issued_at: self.now(),
        };
        RegisterCampaign {
            campaign_id: id.into(),
            sponsor: sponsor.address(),
            fee_bps: cfg.fee_bps,
            holdback_bps: cfg.holdback_bps,
            holdback_window_secs: cfg.holdback_window_secs,
            required_skill_gate_hash: gate,
            max_concurrent_leases: max_leases,
            issued_at: request.issued_at,
            signature: request.sign(self.svc.domain(), sponsor).unwrap().to_vec(),
        }
    }

    pub fn authorization(
        &self,
        campaign: &str,
        task: &str,
        max: u64,
        signer: Address,
    ) -> TaskAuthorization {
        self.authorization_as(&self.sponsor, campaign, task, max, signer)
    }

    pub fn authorization_as(
        &self,
        sponsor: &SigningKey,
        campaign: &str,
        task: &str,
        max: u64,
        signer: Address,
    ) -> TaskAuthorization {
        let c = campaign_hash(&sponsor.address(), campaign);
        TaskAuthorization {
            campaign_hash: c,
            task_hash: task_hash(&c, task),
            verifier_hash: VERIFIER,
            verifier_signer: signer,
            max_gross_micro_usd: max,
            expires_at: T0 + 30 * 86_400,
            sponsor: sponsor.address(),
        }
    }

    pub fn publish(&self, campaign: &str, task: &str, bounty: u64) -> PublishTask {
        self.publish_as(&self.sponsor, campaign, task, bounty)
    }

    pub fn publish_as(
        &self,
        sponsor: &SigningKey,
        campaign: &str,
        task: &str,
        bounty: u64,
    ) -> PublishTask {
        let auth = self.authorization_as(sponsor, campaign, task, bounty, self.attestor.address());
        PublishTask {
            campaign_id: campaign.into(),
            task_id: task.into(),
            title: format!("Task {task}"),
            description: "Make the verifier pass.".into(),
            license: "Apache-2.0".into(),
            bounty_micro_usd: bounty,
            sponsor_signature: auth
                .sign(self.svc.domain(), sponsor)
                .unwrap()
                .to_bytes()
                .to_vec(),
            authorization: auth,
        }
    }

    pub fn register_contributor(
        &self,
        who: &SigningKey,
        credential_for: Option<&str>,
    ) -> RegisterContributor {
        let request = BountyRequest {
            signer: who.address(),
            action: ACTION_REGISTER_CONTRIBUTOR,
            subject: [0; 32],
            issued_at: self.now(),
        };
        let skill_credentials = credential_for
            .map(|c| {
                let credential = SkillCredential {
                    contributor: who.address(),
                    campaign_hash: self.campaign_hash(c),
                    skill_gate_hash: GATE,
                    expires_at: T0 + 365 * 86_400,
                };
                vec![SignedSkillCredential {
                    signature: credential
                        .sign(self.svc.domain(), &self.issuer)
                        .unwrap()
                        .to_bytes()
                        .to_vec(),
                    credential,
                }]
            })
            .unwrap_or_default();
        RegisterContributor {
            contributor: who.address(),
            issued_at: request.issued_at,
            signature: request.sign(self.svc.domain(), who).unwrap().to_vec(),
            skill_credentials,
        }
    }

    pub fn claim(&self, who: &SigningKey, task_hash: Bytes32) -> ClaimTask {
        let request = BountyRequest {
            signer: who.address(),
            action: ACTION_CLAIM,
            subject: task_hash,
            issued_at: self.now(),
        };
        ClaimTask {
            contributor: who.address(),
            issued_at: request.issued_at,
            signature: request.sign(self.svc.domain(), who).unwrap().to_vec(),
        }
    }

    pub fn submit(
        &self,
        who: &SigningKey,
        task_hash: Bytes32,
        generation: u64,
        artifact: &[u8],
    ) -> SubmitArtifact {
        let artifact_hash = sha256(artifact);
        let request = BountyRequest {
            signer: who.address(),
            action: ACTION_SUBMIT,
            subject: submit_subject(&task_hash, &artifact_hash, generation),
            issued_at: self.now(),
        };
        SubmitArtifact {
            contributor: who.address(),
            lease_generation: generation,
            artifact_hash,
            artifact: artifact.to_vec(),
            issued_at: request.issued_at,
            signature: request.sign(self.svc.domain(), who).unwrap().to_vec(),
        }
    }

    pub fn finalize(&self, who: &SigningKey, task_hash: Bytes32, generation: u64) -> FinalizeTask {
        let receipt = self.svc.pending_receipt(&task_hash).unwrap();
        FinalizeTask {
            lease_generation: generation,
            contributor_signature: receipt
                .sign(self.svc.domain(), who)
                .unwrap()
                .to_bytes()
                .to_vec(),
            receipt,
        }
    }
}
