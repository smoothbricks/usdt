#![cfg(feature = "des")]
use dof::{des::deserialize_probe_instances, Section};

// The unmodified __TEXT,__dof_genusdt section of a linked arm64 executable.
// Its two independently listed tick probes fire from different TS functions.
const DOF: &[u8] = include_bytes!("fixtures/two-functions.dof");

#[test]
fn same_name_preserves_each_functions_firing_and_enabled_offsets() {
    let mut rows = Vec::new();
    deserialize_probe_instances(DOF, |provider, p| {
        assert_eq!((provider, p.name.as_str()), ("genusdt", "tick"));
        rows.push((p.function, p.address, p.offsets, p.enabled_offsets));
    })
    .unwrap();
    rows.sort();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for ((name, base, fires, guards), (symbol, fire)) in rows
        .iter()
        .zip([("sc_f_fireLeft", 0xbbd0u64), ("sc_f_fireRight", 0xbc10)])
    {
        assert_eq!(name, symbol);
        assert_eq!(fires.len(), 1);
        assert_eq!(guards.len(), 1);
        assert_ne!(fires, guards);
        // Apple's linker uses signed displacements from this DOF section's
        // address (image-relative 0x11438) when dofpr_addr is zero.
        assert_eq!(*base, 0);
        assert_eq!(
            0x11438u64.checked_add_signed(i64::from(fires[0] as i32)),
            Some(fire)
        );
    }
    assert_eq!(
        Section::from_bytes(DOF).unwrap().providers["genusdt"]
            .probes
            .len(),
        1
    );
}

#[test]
fn incomplete_sections_refuse_without_a_partial_result() {
    for end in 0..DOF.len() {
        let _ = deserialize_probe_instances(&DOF[..end], |_, _| {});
    }
    assert!(deserialize_probe_instances(&DOF[..12], |_, _| {}).is_err());
}
