use super::*;

#[test]
fn failed_destination_keeps_previous_profile_inactive() {
    let mut active = WorkspaceSnapshot {
        generation: 1,
        uid: Some("A".into()),
        root: None,
    };
    let next = WorkspaceSnapshot {
        generation: 2,
        uid: Some("B".into()),
        root: None,
    };
    let mut published = Some("A".to_owned());
    let result = publish_selection(&mut active, next, |snapshot| {
        if snapshot.uid.is_some() {
            anyhow::bail!("destination cannot be read");
        }
        published = snapshot.uid.clone();
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(published, None);
    assert_eq!(active.uid, None);
}

#[test]
fn cannot_switch_when_previous_profile_cannot_be_cleared() {
    let previous = WorkspaceSnapshot {
        generation: 1,
        uid: Some("A".into()),
        root: None,
    };
    let mut active = previous.clone();
    let next = WorkspaceSnapshot {
        generation: 2,
        uid: Some("B".into()),
        root: None,
    };
    let result = publish_selection(&mut active, next, |snapshot| {
        assert!(snapshot.uid.is_none());
        anyhow::bail!("cannot remove the old file");
    });
    assert!(result.is_err());
    assert_eq!(active, previous);
}
