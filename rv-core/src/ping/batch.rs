use std::collections::HashMap;

use rv_config::{MEMBER_SEP, Profile};

use crate::tune::Tune;

pub struct Batch {
    pub names: Vec<String>,
    pub profiles: Vec<Profile>,
    pub broken: Vec<(String, String)>,
}

pub fn prepare(all: Vec<Profile>, wanted: Vec<String>, tune: &Tune) -> Batch {
    let mut index = HashMap::with_capacity(all.len());
    for profile in &all {
        index.entry(profile.remarks.as_str()).or_insert(profile);
    }
    let lookup = |name: &str| {
        if let Some(&profile) = index.get(name) {
            return Some(profile.clone());
        }
        let (base, tag) = name.split_once(MEMBER_SEP)?;
        index.get(base)?.member(tag)
    };
    let mut batch = Batch { names: Vec::new(), profiles: Vec::new(), broken: Vec::new() };
    for name in wanted {
        let Some(mut profile) = lookup(&name) else { continue };
        match tune.apply(&mut profile) {
            Ok(()) => {
                batch.names.push(name);
                batch.profiles.push(profile);
            }
            Err(error) => batch.broken.push((name, error)),
        }
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_batch_matches_first_profile_and_member_lookup() {
        let mut all = rv_config::parse_subscription_dial(
            "vless://9205c503-358f-4d8d-a081-20c98eddf64a@127.0.0.1:1?type=tcp&security=none#one",
        ).unwrap();
        let tag = all[0].outbounds[0].tag.clone();
        let member = format!("one{MEMBER_SEP}{tag}");
        let mut duplicate = all[0].clone();
        duplicate.outbounds.clear();
        all.push(duplicate);
        let batch = prepare(all, vec![member.clone(), "missing".into(), "one".into(), "one".into()], &Tune::default());
        assert_eq!(batch.names, [member, "one".into(), "one".into()]);
        assert_eq!(batch.profiles.len(), 3);
        assert!(batch.profiles.iter().all(|p| !p.outbounds.is_empty()));
        assert!(batch.broken.is_empty());
    }
}
