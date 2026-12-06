//! Read-only v4 configuration tools. No credentials are verified and no
//! runtime is started by this module.

mod canonical;
mod cli;
mod load;
mod merge;
#[cfg(test)]
mod migrate;
mod model;
mod schema;
mod source;

pub(crate) use cli::run;

#[cfg(test)]
#[test]
fn assembled_parts_and_single_document_validate_to_the_same_model() {
    use load::validate;
    use merge::Part;
    use source::Shape;

    let node = r#"
version = 4

[node]
role = "core"
private = "private-fixture"
root-grant = "operational-fixture"
revocation-grant = "revocation-fixture"
"#;
    let trust = r#"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "trust-fixture"
policy = "policy-fixture"
"#;
    let listener = r#"
[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://192.0.2.7:7443"
"#;
    let single = [node, trust, listener].concat();
    let single = validate(Shape::SingleFile, &[Part::new(0, "<single>", &single)]).unwrap();
    let merged = validate(
        Shape::Directory,
        &[
            Part::new(2, "20-listen.toml", listener),
            Part::new(0, "00-node.toml", node),
            Part::new(1, "10-trust.toml", trust),
        ],
    )
    .unwrap();
    assert_eq!(single, merged);
}

#[cfg(test)]
#[test]
fn edge_requires_single_file_even_if_directory_has_one_shard() {
    let edge = r#"
version = 4
endpoint = "direct://192.0.2.7:7443"
[credential]
private = "private-fixture"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "trust-fixture"
policy = "policy-fixture"
"#;
    assert!(
        load::validate(
            source::Shape::SingleFile,
            &[merge::Part::new(0, "<single>", edge)]
        )
        .is_ok()
    );
    assert!(matches!(
        load::validate(
            source::Shape::Directory,
            &[merge::Part::new(0, "edge.toml", edge)]
        ),
        Err(load::LoadError::EdgeDirectory)
    ));
}
