//! Tests for the pure v4 shard merger.
//!
//! Everything here is in-memory: no filesystem, no environment, no network.

use super::{
    merge, Error, ErrorCode, Part, MAX_DEPTH, MAX_PARTS, MAX_PART_BYTES, MAX_SINGLE_FILE_BYTES,
};
use toml::{Table, Value};

const CANARY: &str = "CANARY-SECRET-DO-NOT-ECHO-7f3a";

fn part<'a>(slot: u8, name: &'a str, text: &'a str) -> Part<'a> {
    Part::new(slot, name, text)
}

fn shards(input: &[(&str, &str)]) -> Result<Table, Error> {
    let parts: Vec<Part<'_>> = input
        .iter()
        .enumerate()
        .map(|(index, pair)| {
            let slot = u8::try_from(index).unwrap_or(u8::MAX);
            Part::new(slot, pair.0, pair.1)
        })
        .collect();
    merge(&parts)
}

fn expect_ok(result: Result<Table, Error>) -> Table {
    match result {
        Ok(table) => table,
        Err(error) => panic!("unexpected merge failure: {}", error.code_str()),
    }
}

fn expect_err(result: Result<Table, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected merge failure"),
        Err(error) => error,
    }
}

fn table_at<'a>(table: &'a Table, key: &str) -> &'a Table {
    match table.get(key) {
        Some(Value::Table(found)) => found,
        _ => panic!("expected table at requested key"),
    }
}

fn array_at<'a>(table: &'a Table, key: &str) -> &'a Vec<Value> {
    match table.get(key) {
        Some(Value::Array(found)) => found,
        _ => panic!("expected array at requested key"),
    }
}

fn nested_tables(depth: usize) -> String {
    let mut text = String::new();
    for level in 1..=depth {
        text.push('[');
        for segment in 0..level {
            if segment > 0 {
                text.push('.');
            }
            text.push('a');
        }
        text.push_str("]\n");
    }
    text
}

fn assert_no_canary(error: &Error) {
    let prefix = &CANARY[..8];
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(CANARY), "canary leaked in error output");
        assert!(!rendered.contains(prefix), "canary prefix leaked");
    }
}

#[test]
fn single_file_and_directory_parts_share_the_same_merge_api() {
    let single = r#"
version = 4
instance = "default"

[routing]
upstream = "direct://192.0.2.1:7443"
downstream = "wss://edge.example.test/tunnel"

[limits]
connections = 64
"#;
    let first = r#"
version = 4
instance = "default"

[routing]
upstream = "direct://192.0.2.1:7443"
"#;
    let second = r#"
[routing]
downstream = "wss://edge.example.test/tunnel"

[limits]
connections = 64
"#;

    let from_file = expect_ok(merge(&[part(0, "<single>", single)]));
    let from_directory = expect_ok(shards(&[("a.toml", first), ("b.toml", second)]));
    assert_eq!(from_file, from_directory);
    assert_eq!(
        from_file.get("version").and_then(Value::as_integer),
        Some(4)
    );
}

#[test]
fn merge_is_order_independent_and_duplicate_order_is_canonical() {
    let a = ("a.toml", "version = 4\n[core]\nleft = 1\n");
    let b = ("b.toml", "instance = \"default\"\n[core]\nright = 2\n");
    assert_eq!(
        expect_ok(shards(&[a, b])),
        expect_ok(shards(&[b, a])),
        "part order changed the merged document"
    );

    let left = ("a.toml", "version = 4\nsame = 1\n");
    let right = ("b.toml", "same = 2\n");
    let forward = expect_err(shards(&[left, right]));
    let reverse = expect_err(shards(&[right, left]));
    assert_eq!(forward.code(), ErrorCode::DuplicateKey);
    assert_eq!(reverse.code(), ErrorCode::DuplicateKey);
    // Canonical label order decides the pair, not caller iteration order.
    assert_eq!(forward.shard(), Some(1));
    assert_eq!(forward.first_shard(), Some(0));
    assert_eq!(reverse.shard(), Some(0));
    assert_eq!(reverse.first_shard(), Some(1));
    let rendered = format!("{forward:?}");
    assert!(!rendered.contains("a.toml"));
    assert!(!rendered.contains("b.toml"));
}

#[test]
fn top_level_scalars_and_version_are_leaf_unique_and_never_filled() {
    let duplicate_version = expect_err(shards(&[
        ("a.toml", "version = 4\n"),
        ("b.toml", "version = 4\n"),
    ]));
    assert_eq!(duplicate_version.code(), ErrorCode::DuplicateKey);

    let duplicate_instance = expect_err(shards(&[
        ("a.toml", "instance = \"default\"\n"),
        ("b.toml", "instance = \"other\"\n"),
    ]));
    assert_eq!(duplicate_instance.code(), ErrorCode::DuplicateKey);

    let distinct = expect_ok(shards(&[
        ("a.toml", "instance = \"default\"\n"),
        ("b.toml", "version = 4\n"),
    ]));
    assert_eq!(distinct.get("version").and_then(Value::as_integer), Some(4));

    let missing = expect_ok(shards(&[
        ("a.toml", "instance = \"default\"\n"),
        ("b.toml", "[limits]\nconnections = 1\n"),
    ]));
    assert!(
        missing.get("version").is_none(),
        "missing version must reach the schema layer unfilled"
    );
}

#[test]
fn tables_may_be_defined_by_disjoint_subpaths() {
    let table = expect_ok(shards(&[
        (
            "a.toml",
            "[routing]\nupstream = \"direct://192.0.2.1:7443\"\n",
        ),
        ("b.toml", "[routing]\ndownstream = \"wss://edge.test/t\"\n"),
    ]));
    let routing = table_at(&table, "routing");
    assert_eq!(
        routing.get("upstream").and_then(Value::as_str),
        Some("direct://192.0.2.1:7443")
    );
    assert_eq!(
        routing.get("downstream").and_then(Value::as_str),
        Some("wss://edge.test/t")
    );

    let nested = expect_ok(shards(&[
        ("a.toml", "[outer.inner]\nleft = 1\n"),
        ("b.toml", "[outer.other]\nright = 2\n"),
    ]));
    assert_eq!(
        table_at(table_at(&nested, "outer"), "inner")
            .get("left")
            .and_then(Value::as_integer),
        Some(1)
    );
    assert_eq!(
        table_at(table_at(&nested, "outer"), "other")
            .get("right")
            .and_then(Value::as_integer),
        Some(2)
    );
}

#[test]
fn repeated_empty_tables_are_rejected() {
    let repeated = expect_err(shards(&[
        ("a.toml", "[routing]\n"),
        ("b.toml", "[routing]\n"),
    ]));
    assert_eq!(repeated.code(), ErrorCode::EmptyTableDuplicate);
    assert_eq!(repeated.code_str(), "E_DUPLICATE_KEY");
    assert_eq!(repeated.first_shard(), Some(0));

    let dotted = expect_err(shards(&[
        ("a.toml", "outer.inner = {}\n"),
        ("b.toml", "[outer.inner]\n"),
    ]));
    assert_eq!(dotted.code(), ErrorCode::EmptyTableDuplicate);

    // The repeated-empty rule is about declarations, not about the temporary
    // merged state: a populated middle shard does not make two empty
    // declarations compatible.
    let interleaved = expect_err(shards(&[
        ("a.toml", "[routing]\n"),
        ("b.toml", "[routing]\nupstream = \"x\"\n"),
        ("c.toml", "[routing]\n"),
    ]));
    assert_eq!(interleaved.code(), ErrorCode::EmptyTableDuplicate);
    assert_eq!(interleaved.first_shard(), Some(0));

    let later_empty = expect_err(shards(&[
        ("a.toml", "[routing]\nupstream = \"x\"\n"),
        ("b.toml", "[routing]\n"),
        ("c.toml", "[routing]\n"),
    ]));
    assert_eq!(later_empty.code(), ErrorCode::EmptyTableDuplicate);
    assert_eq!(later_empty.first_shard(), Some(1));

    // Different empty table paths below one shared parent are disjoint.
    let disjoint_empty = expect_ok(shards(&[
        ("a.toml", "[outer.left]\n"),
        ("b.toml", "[outer.right]\n"),
    ]));
    assert!(table_at(&disjoint_empty, "outer").get("left").is_some());
    assert!(table_at(&disjoint_empty, "outer").get("right").is_some());

    // An empty declaration next to a populated one has no colliding leaf and
    // is therefore accepted; only two empty declarations at the same path are
    // ambiguous enough to reject.
    let mixed = expect_ok(shards(&[
        ("a.toml", "[routing]\n"),
        (
            "b.toml",
            "[routing]\nupstream = \"direct://192.0.2.1:7443\"\n",
        ),
    ]));
    assert_eq!(
        table_at(&mixed, "routing")
            .get("upstream")
            .and_then(Value::as_str),
        Some("direct://192.0.2.1:7443")
    );
}

#[test]
fn duplicate_leaves_and_table_leaf_shape_conflicts_are_rejected() {
    let leaf = expect_err(shards(&[("a.toml", "x = 1\n"), ("b.toml", "x = 2\n")]));
    assert_eq!(leaf.code(), ErrorCode::DuplicateKey);

    let table_then_leaf = expect_err(shards(&[
        ("a.toml", "[routing]\nupstream = \"x\"\n"),
        ("b.toml", "routing = \"y\"\n"),
    ]));
    assert_eq!(table_then_leaf.code(), ErrorCode::ShapeConflict);

    let leaf_then_table = expect_err(shards(&[
        ("a.toml", "routing = \"y\"\n"),
        ("b.toml", "[routing]\nupstream = \"x\"\n"),
    ]));
    assert_eq!(leaf_then_table.code(), ErrorCode::ShapeConflict);

    let nested_shape = expect_err(shards(&[
        ("a.toml", "[routing]\nupstream = \"x\"\n"),
        ("b.toml", "[routing.upstream]\nx = 1\n"),
    ]));
    assert_eq!(nested_shape.code(), ErrorCode::ShapeConflict);

    assert_eq!(leaf.line(), None);
    assert_eq!(leaf.column(), None);
}

#[test]
fn arrays_and_array_tables_are_never_merged_across_parts() {
    let arrays = expect_err(shards(&[
        ("a.toml", "listen = [\"a\"]\n"),
        ("b.toml", "listen = [\"b\"]\n"),
    ]));
    assert_eq!(arrays.code(), ErrorCode::DuplicateKey);

    let tables = expect_err(shards(&[
        ("a.toml", "[[listen]]\naddress = \"0.0.0.0:7443\"\n"),
        ("b.toml", "[[listen]]\naddress = \"0.0.0.0:7444\"\n"),
    ]));
    assert_eq!(tables.code(), ErrorCode::DuplicateKey);

    let shape = expect_err(shards(&[
        ("a.toml", "[[listen]]\naddress = \"0.0.0.0:7443\"\n"),
        ("b.toml", "[listen]\naddress = \"0.0.0.0:7444\"\n"),
    ]));
    assert_eq!(shape.code(), ErrorCode::ShapeConflict);

    // Within one part the parser owns array syntax and appending; merge does
    // not touch it.
    let one_part = expect_ok(shards(&[(
        "a.toml",
        "[[listen]]\naddress = \"0.0.0.0:7443\"\n[[listen]]\naddress = \"0.0.0.0:7444\"\n",
    )]));
    assert_eq!(array_at(&one_part, "listen").len(), 2);

    let nested_array = expect_err(shards(&[
        ("a.toml", "[routing]\npaths = [1]\n"),
        ("b.toml", "[routing]\npaths = [2]\n"),
    ]));
    assert_eq!(nested_array.code(), ErrorCode::DuplicateKey);
}

#[test]
fn dotted_keys_use_the_same_logical_leaf_paths_as_tables() {
    let dotted_vs_table = expect_err(shards(&[
        ("a.toml", "a.b.c = 1\n"),
        ("b.toml", "[a.b]\nc = 2\n"),
    ]));
    assert_eq!(dotted_vs_table.code(), ErrorCode::DuplicateKey);

    let mixed_dotted = expect_err(shards(&[
        ("a.toml", "[a]\nb.c = 1\n"),
        ("b.toml", "[a.b]\nc = 2\n"),
    ]));
    assert_eq!(mixed_dotted.code(), ErrorCode::DuplicateKey);

    let disjoint = expect_ok(shards(&[("a.toml", "a.b = 1\n"), ("b.toml", "a.c = 2\n")]));
    let a = table_at(&disjoint, "a");
    assert_eq!(a.get("b").and_then(Value::as_integer), Some(1));
    assert_eq!(a.get("c").and_then(Value::as_integer), Some(2));

    let mixed_table = expect_ok(shards(&[
        ("a.toml", "outer.inner.left = 1\n"),
        ("b.toml", "[outer.inner]\nright = 2\n"),
    ]));
    let inner = table_at(table_at(&mixed_table, "outer"), "inner");
    assert_eq!(inner.get("left").and_then(Value::as_integer), Some(1));
    assert_eq!(inner.get("right").and_then(Value::as_integer), Some(2));

    // A quoted dot is part of the key, not a path separator. The parser has
    // already made that distinction; merge must not flatten it.
    let quoted = expect_ok(shards(&[
        ("a.toml", "\"a.b\" = 1\n"),
        ("b.toml", "[a.b]\nc = 2\n"),
    ]));
    assert_eq!(quoted.get("a.b").and_then(Value::as_integer), Some(1));
    let quoted_a = table_at(&quoted, "a");
    let quoted_b = table_at(quoted_a, "b");
    assert_eq!(quoted_b.get("c").and_then(Value::as_integer), Some(2));

    let empty_dotted = expect_err(shards(&[
        ("a.toml", "a.b = {}\n"),
        ("b.toml", "a.b = {}\n"),
    ]));
    assert_eq!(empty_dotted.code(), ErrorCode::EmptyTableDuplicate);
}

#[test]
fn syntax_errors_report_only_safe_categories_and_positions() {
    let error = expect_err(merge(&[part(0, "core.toml", "version = @\n")]));
    assert_eq!(error.code(), ErrorCode::Syntax);
    assert_eq!(error.code_str(), "E_SYNTAX");
    assert_eq!(error.shard(), Some(0));
    assert_eq!(error.line(), Some(1));
    assert!(matches!(error.column(), Some(column) if column >= 1));
    assert!(format!("{error}").contains("E_SYNTAX"));

    // Duplicate keys inside one document are owned by the TOML parser; the
    // cross-part duplicate category is not silently widened to cover them.
    let intra_document = expect_err(merge(&[part(0, "core.toml", "x = 1\nx = 2\n")]));
    assert_eq!(intra_document.code(), ErrorCode::DuplicateKey);
    assert_eq!(intra_document.code_str(), "E_DUPLICATE_KEY");
    assert_eq!(intra_document.shard(), Some(0));
    assert_eq!(intra_document.first_shard(), Some(0));
    assert_eq!(intra_document.line(), Some(2));
    assert!(matches!(intra_document.column(), Some(column) if column >= 1));
}

#[test]
fn repeated_table_declarations_inside_one_part_are_duplicate_keys() {
    let duplicate_header = expect_err(merge(&[part(
        0,
        "core.toml",
        "[routing]\naccept-overlay = true\n[routing]\naccept-overlay = false\n",
    )]));
    assert_eq!(duplicate_header.code(), ErrorCode::DuplicateKey);
    assert_eq!(duplicate_header.first_shard(), Some(0));

    let one_part_arrays = merge(&[part(
        0,
        "core.toml",
        "[[listen]]\ntransport = 'direct'\n[[listen]]\ntransport = 'wss'\n",
    )]);
    assert!(
        one_part_arrays.is_ok(),
        "array tables in one shard are valid"
    );
}

#[test]
fn budgets_are_enforced_before_parsing_and_cover_single_and_multi_input() {
    let exact_single = " ".repeat(MAX_SINGLE_FILE_BYTES);
    let single = [part(0, "<single>", &exact_single)];
    assert!(
        merge(&single).is_ok(),
        "single file must be allowed the full document budget"
    );

    let over_single = " ".repeat(MAX_SINGLE_FILE_BYTES + 1);
    let single = [part(0, "<single>", &over_single)];
    assert_eq!(
        expect_err(merge(&single)).code(),
        ErrorCode::DocumentTooLarge
    );

    let exact_member = " ".repeat(MAX_PART_BYTES);
    let two = [
        part(0, "a.toml", &exact_member),
        part(1, "b.toml", &exact_member),
    ];
    assert!(merge(&two).is_ok());

    let over_member = " ".repeat(MAX_PART_BYTES + 1);
    let lone_member = [part(0, "a.toml", &over_member)];
    assert_eq!(
        expect_err(merge(&lone_member)).code(),
        ErrorCode::ShardTooLarge
    );
    let two = [part(0, "a.toml", &over_member), part(1, "b.toml", "")];
    assert_eq!(expect_err(merge(&two)).code(), ErrorCode::ShardTooLarge);

    let names = ["a.toml", "b.toml", "c.toml", "d.toml", "e.toml"];
    let parts: Vec<Part<'_>> = names
        .iter()
        .enumerate()
        .map(|(slot, name)| {
            let slot = u8::try_from(slot).unwrap_or(u8::MAX);
            part(slot, name, &exact_member)
        })
        .collect();
    let total = expect_err(merge(&parts));
    assert_eq!(total.code(), ErrorCode::DocumentTooLarge);
    assert_eq!(total.shard(), Some(4));

    let names: Vec<String> = (0..=MAX_PARTS)
        .map(|index| format!("s{index:02}.toml"))
        .collect();
    let parts: Vec<Part<'_>> = names
        .iter()
        .enumerate()
        .map(|(slot, name)| {
            let slot = u8::try_from(slot).unwrap_or(u8::MAX);
            part(slot, name, " ")
        })
        .collect();
    let count = expect_err(merge(&parts));
    assert_eq!(count.code(), ErrorCode::TooManyShards);
    assert_eq!(count.shard(), None);

    let empty: [Part<'_>; 0] = [];
    assert_eq!(expect_err(merge(&empty)).code(), ErrorCode::EmptyInput);
}

#[test]
fn depth_is_bounded_for_tables_and_arrays_without_recursive_merging() {
    let allowed = nested_tables(MAX_DEPTH);
    assert!(
        merge(&[part(0, "core.toml", &allowed)]).is_ok(),
        "MAX_DEPTH levels must remain accepted"
    );

    let too_deep = nested_tables(MAX_DEPTH + 1);
    let table_error = expect_err(merge(&[part(0, "core.toml", &too_deep)]));
    assert_eq!(table_error.code(), ErrorCode::DepthExceeded);

    let arrays = format!(
        "value = {}1{}",
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    let array_error = expect_err(merge(&[part(0, "core.toml", &arrays)]));
    assert_eq!(array_error.code(), ErrorCode::DepthExceeded);

    // The pinned parser has its own guard; whether it reports syntax or our
    // stricter post-parse limit, a hostile nesting cannot reach the merge
    // recursion.
    let hostile = format!("value = {}1{}", "[".repeat(96), "]".repeat(96));
    let hostile_error = expect_err(merge(&[part(0, "core.toml", &hostile)]));
    assert!(matches!(
        hostile_error.code(),
        ErrorCode::Syntax | ErrorCode::DepthExceeded
    ));
}

#[test]
fn merge_does_not_interpret_include_environment_or_schema_semantics() {
    let table = expect_ok(merge(&[part(
        0,
        "<single>",
        "include = \"other.toml\"\npath = \"$BOREAS_HOME\"\nrole = \"edge\"\nmaterials = \"/tmp/m\"\n",
    )]));
    assert_eq!(
        table.get("include").and_then(Value::as_str),
        Some("other.toml")
    );
    assert_eq!(
        table.get("path").and_then(Value::as_str),
        Some("$BOREAS_HOME")
    );
    assert!(table.get("version").is_none());
    assert!(table.get("tun").is_none());
}

#[test]
fn errors_and_part_debug_never_echo_secret_canaries() {
    let syntax_text = format!("version = 4\nsecret = \"{CANARY}\"\nbroken = [1,\n");
    let syntax_error = expect_err(merge(&[part(0, "core.toml", &syntax_text)]));
    assert_eq!(syntax_error.code(), ErrorCode::Syntax);
    assert_no_canary(&syntax_error);

    let first = format!("{CANARY} = 1\n");
    let second = format!("{CANARY} = 2\n");
    let duplicate_error = expect_err(shards(&[("a.toml", &first), ("b.toml", &second)]));
    assert_eq!(duplicate_error.code(), ErrorCode::DuplicateKey);
    assert_no_canary(&duplicate_error);

    let scalar = format!("{CANARY} = 1\n");
    let table = format!("[{CANARY}]\nx = 1\n");
    let shape_error = expect_err(shards(&[("a.toml", &scalar), ("b.toml", &table)]));
    assert_eq!(shape_error.code(), ErrorCode::ShapeConflict);
    assert_no_canary(&shape_error);

    let bad_key = format!("{CANARY} = @\n");
    let key_error = expect_err(merge(&[part(0, "core.toml", &bad_key)]));
    assert_eq!(key_error.code(), ErrorCode::Syntax);
    assert_no_canary(&key_error);

    let part_debug = format!("{:?}", part(0, "core.toml", CANARY));
    assert!(!part_debug.contains(CANARY));
    assert!(!part_debug.contains("core.toml"));
}
