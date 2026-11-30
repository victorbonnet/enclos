//! Explicit feature associations and stage observations supplied by a runtime.
use crate::HeldTaskId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feature {
    pub id: HeldTaskId,
    pub label: String,
    pub stages: Vec<Stage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub label: String,
    pub owner: Option<String>,
    pub status: Option<String>,
    pub wait: Option<Wait>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Wait {
    Person,
    Team,
    Scheduled,
    Failure,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Current,
    Stale,
    Unsupported,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub revision: u64,
    pub observed_at: i64,
    pub features: Vec<Feature>,
}

impl Snapshot {
    /// Validate the complete snapshot before replacing any previous report.
    pub fn normalized(mut self) -> Option<Self> {
        if self.revision == 0 || self.observed_at <= 0 || self.features.len() > 8 {
            return None;
        }
        let mut ids = std::collections::HashSet::new();
        for feature in &mut self.features {
            if !ids.insert(feature.id.clone()) || feature.stages.len() > 8 {
                return None;
            }
            feature.label = line(&feature.label, 120)?;
            for stage in &mut feature.stages {
                stage.label = line(&stage.label, 120)?;
                stage.owner = stage.owner.as_deref().and_then(|s| line(s, 80));
                stage.status = stage.status.as_deref().and_then(|s| line(s, 80));
                stage.reason = stage.reason.as_deref().and_then(|s| line(s, 200));
            }
        }
        Some(self)
    }
}

fn line(text: &str, max: usize) -> Option<String> {
    let text = crate::visible::stripped(text, true);
    let text: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect();
    let text = crate::visible::stripped(&text, false);
    (!text.is_empty()).then_some(text)
}
