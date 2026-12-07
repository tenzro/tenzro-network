//! Minimum platform levels, and the no-debug rule.
//!
//! A vendor signature proves a report came from real hardware. It does not
//! prove the hardware runs firmware with the vendor's published fixes: a
//! platform at an old level still signs reports that verify. This module holds
//! the lowest level each platform may report before its evidence counts, in
//! one table, [`MINIMUMS`], and the check every verifier runs against it.
//!
//! Every value in the table is one a vendor published, with the bulletin and
//! its date beside it. A level no vendor document states is `None`: no minimum
//! is set for it and the check passes it. Nothing here is estimated.
//!
//! Debugging is not in the table because no platform may have it on:
//! [`require_debug_disabled`] refuses it everywhere.
//!
//! Blocks verify reports with this table from the epoch of
//! `feature.tee_minimums.activation_epoch`, so once that gate is live a
//! changed value is a consensus change and ships behind a gate of its own.
//!
//! What no level covers: someone with the machine in their hands. Memory-bus
//! interposers (Battering RAM, WireTap, TEE.fail) read and forge the secrets
//! of TDX and SEV-SNP at any firmware level, and Intel and AMD place physical
//! attacks outside their threat models. That is reported separately, as
//! [`super::HardwareCustody`].

use super::fail;
use crate::error::Result;

/// A platform the table tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    IntelTdx,
    IntelSgx,
    /// SEV-SNP on one CPU, as the report's CPUID fields name it. AMD numbers
    /// levels per CPU, so a level means nothing without these.
    AmdSevSnp {
        family: u8,
        model: u8,
        stepping: u8,
    },
    AwsNitro,
    NvidiaGpu,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IntelTdx => f.write_str("Intel TDX"),
            Self::IntelSgx => f.write_str("Intel SGX"),
            Self::AmdSevSnp {
                family,
                model,
                stepping,
            } => write!(
                f,
                "AMD SEV-SNP CPU family 0x{family:02x} model 0x{model:02x} stepping {stepping}"
            ),
            Self::AwsNitro => f.write_str("AWS Nitro"),
            Self::NvidiaGpu => f.write_str("NVIDIA GPU"),
        }
    }
}

/// The part of a platform a level counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    /// Intel's `tcbEvaluationDataNumber`: which TCB recovery the signed TCB
    /// info that judged the platform includes.
    TcbEvaluationDataNumber,
    /// SEV-SNP `TCB[BOOT_LOADER]`.
    Bootloader,
    /// SEV-SNP `TCB[TEE]`.
    TeeOs,
    /// SEV-SNP `TCB[SNP]`, the SEV firmware.
    SnpFirmware,
    /// SEV-SNP `TCB[MICROCODE]`.
    Microcode,
    /// A platform whose vendor publishes no numbered level.
    Platform,
}

impl Component {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TcbEvaluationDataNumber => "TCB evaluation data number",
            Self::Bootloader => "bootloader",
            Self::TeeOs => "TEE OS",
            Self::SnpFirmware => "SNP firmware",
            Self::Microcode => "microcode",
            Self::Platform => "platform",
        }
    }
}

/// The lowest value one component may report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    pub component: Component,
    /// `None`: unset. No vendor document states a minimum, so none is applied.
    pub at_least: Option<u32>,
    /// The vendor document the value is from and its date, or why it is unset.
    pub source: &'static str,
}

/// The levels of one platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformMinimum {
    pub platform: Platform,
    pub name: &'static str,
    pub levels: &'static [Level],
}

/// A table of minimums. An empty one means the rule is not in force.
pub type Minimums = &'static [PlatformMinimum];

/// No minimum applies: what a block verifies under before the gate's epoch.
pub const NOT_IN_FORCE: Minimums = &[];

const fn at_least(component: Component, value: u32, source: &'static str) -> Level {
    Level {
        component,
        at_least: Some(value),
        source,
    }
}

const fn unset(component: Component, why: &'static str) -> Level {
    Level {
        component,
        at_least: None,
        source: why,
    }
}

/// <https://api.trustedservices.intel.com/tdx/certification/v4/tcbevaluationdatanumbers>
/// read 2026-12-01: number 22 is the newest, TCB recovery event 2026-08-11,
/// TCB date 2026-08-12. The `update=standard` TCB info was still at 20 on
/// that day, so collateral is fetched with `update=early`.
const INTEL_PCS: &str = "Intel PCS TDX TCB evaluation data number 22, TCB recovery of 2026-08-11";

/// <https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3059.html>
/// (CVE-2026-0462, initial version 2026-11-10, read 2026-12-01), column
/// "TCB Values for SNP Attestation": EPYC 7003 `TCB[SNP]=0x1F`, 8004 and 9004
/// `0x1E`, 8005 and 9005 `0x8`. It supersedes AMD-SB-3037 (0x1E, 0x1D, 0x6)
/// and AMD-SB-3019 (0x18, 0x17). The SEV firmware carrying it is dated
/// 2026-08-12.
const AMD_SB_3059: &str = "AMD-SB-3059, 2026-11-10";

/// <https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3027.html>
/// (initial 2026-01-15, TCB values added 2026-02-27, read 2026-12-01), column
/// "TCB Value for Attestation". Each value stands beside the microcode patch
/// it belongs to, and the patch level names the CPU: Milan B1 0x0A0011DE,
/// Milan-X 0x0A001247, Genoa 0x0A101156, Genoa-X 0x0A101251, Bergamo and Siena
/// 0x0AA0021B, Turin C1 0x0B002151, Turin Dense B0 0x0B10104E.
///
/// AMD-SB-3061 (CVE-2026-40671, 2026-11-10) names newer microcode patches but
/// states no TCB value for them, so it raises nothing here.
const AMD_SB_3027: &str = "AMD-SB-3027, revised 2026-02-27";

const NO_AMD_VALUE: &str = "unset: no AMD bulletin read on 2026-12-01 states a value";

const fn snp(
    name: &'static str,
    (family, model, stepping): (u8, u8, u8),
    levels: &'static [Level],
) -> PlatformMinimum {
    PlatformMinimum {
        platform: Platform::AmdSevSnp {
            family,
            model,
            stepping,
        },
        name,
        levels,
    }
}

/// The minimums in force.
pub const MINIMUMS: Minimums = &[
    PlatformMinimum {
        platform: Platform::IntelTdx,
        name: "Intel TDX",
        // Intel judges the platform itself (the quote's TCB status must be
        // UpToDate or SWHardeningNeeded); the number fixes which recovery
        // that judgement includes. Source: INTEL_PCS, read 2026-12-01.
        levels: &[at_least(Component::TcbEvaluationDataNumber, 22, INTEL_PCS)],
    },
    PlatformMinimum {
        platform: Platform::IntelSgx,
        name: "Intel SGX",
        levels: &[unset(
            Component::TcbEvaluationDataNumber,
            "unset: this crate has no SGX verifier and refuses SGX evidence outright",
        )],
    },
    snp(
        "AMD SEV-SNP Milan B1 (EPYC 7003)",
        (0x19, 0x01, 1),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 7003 TCB[SNP]=0x1F.
            at_least(Component::SnpFirmware, 0x1F, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Milan B1 TCB[MICROCODE] >= DE.
            at_least(Component::Microcode, 0xDE, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Milan-X (EPYC 7003)",
        (0x19, 0x01, 2),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 7003 TCB[SNP]=0x1F.
            at_least(Component::SnpFirmware, 0x1F, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Milan-X TCB[MICROCODE] >= 47.
            at_least(Component::Microcode, 0x47, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Genoa (EPYC 9004)",
        (0x19, 0x11, 1),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 9004 TCB[SNP]=0x1E.
            at_least(Component::SnpFirmware, 0x1E, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Genoa TCB[MICROCODE] >= 56.
            at_least(Component::Microcode, 0x56, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Genoa-X (EPYC 9004)",
        (0x19, 0x11, 2),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 9004 TCB[SNP]=0x1E.
            at_least(Component::SnpFirmware, 0x1E, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Genoa-X TCB[MICROCODE] >= 51.
            at_least(Component::Microcode, 0x51, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Bergamo or Siena (EPYC 9004, 8004)",
        (0x19, 0xA0, 2),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 8004 and 9004 TCB[SNP]=0x1E.
            at_least(Component::SnpFirmware, 0x1E, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Bergamo TCB[MICROCODE] >= 1B. Siena
            // runs the same patch (0x0AA0021B) and reports the same CPUID.
            at_least(Component::Microcode, 0x1B, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Turin C1 (EPYC 9005)",
        (0x1A, 0x02, 1),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 9005 TCB[SNP]=0x8.
            at_least(Component::SnpFirmware, 0x08, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Turin TCB[MICROCODE] >= 51.
            at_least(Component::Microcode, 0x51, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    snp(
        "AMD SEV-SNP Turin Dense B0 (EPYC 9005)",
        (0x1A, 0x11, 0),
        &[
            // AMD-SB-3059, 2026-11-10: EPYC 9005 TCB[SNP]=0x8.
            at_least(Component::SnpFirmware, 0x08, AMD_SB_3059),
            // AMD-SB-3027, 2026-02-27: Turin Dense TCB[MICROCODE] >= 4E.
            at_least(Component::Microcode, 0x4E, AMD_SB_3027),
            unset(Component::Bootloader, NO_AMD_VALUE),
            unset(Component::TeeOs, NO_AMD_VALUE),
        ],
    ),
    PlatformMinimum {
        platform: Platform::AwsNitro,
        name: "AWS Nitro",
        levels: &[unset(
            Component::Platform,
            "unset: a Nitro attestation document carries no hypervisor or firmware level",
        )],
    },
    PlatformMinimum {
        platform: Platform::NvidiaGpu,
        name: "NVIDIA GPU",
        levels: &[unset(
            Component::Platform,
            "unset: no NVIDIA minimum driver or VBIOS level was verified on 2026-12-01; \
             the GPU's own reference values and the CPU leg's row apply",
        )],
    },
];

/// Refuse evidence whose `reported` levels fall below `table`'s row for
/// `platform`. An empty table refuses nothing. A table in force with no row
/// for the platform refuses it: a level nobody recorded cannot be judged.
pub fn require_level(
    table: Minimums,
    platform: Platform,
    reported: &[(Component, u32)],
) -> Result<()> {
    if table.is_empty() {
        return Ok(());
    }
    let row = table
        .iter()
        .find(|m| m.platform == platform)
        .ok_or_else(|| {
            fail(format!(
                "{platform} has no entry in the minimum-level table, so its level cannot be judged"
            ))
        })?;
    for level in row.levels {
        let Some(required) = level.at_least else {
            continue;
        };
        let what = level.component.as_str();
        let got = reported
            .iter()
            .find(|(c, _)| *c == level.component)
            .map(|(_, v)| *v)
            .ok_or_else(|| {
                fail(format!(
                    "{}: the evidence reports no {what} level; the required minimum is \
                     {required} (0x{required:x}) ({})",
                    row.name, level.source
                ))
            })?;
        if got < required {
            return Err(fail(format!(
                "{}: reported {what} level {got} (0x{got:x}) is below the required minimum \
                 {required} (0x{required:x}) ({})",
                row.name, level.source
            )));
        }
    }
    Ok(())
}

/// Refuse evidence from a workload that can be debugged. A debugger reads the
/// memory the attestation is meant to vouch for, on every platform.
pub fn require_debug_disabled(platform: &str, debug_enabled: bool) -> Result<()> {
    if debug_enabled {
        return Err(fail(format!(
            "{platform}: debug is enabled; evidence counts only with debug disabled"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MILAN: Platform = Platform::AmdSevSnp {
        family: 0x19,
        model: 0x01,
        stepping: 1,
    };

    fn milan(snp: u32, microcode: u32) -> Vec<(Component, u32)> {
        vec![
            (Component::Bootloader, 0),
            (Component::TeeOs, 0),
            (Component::SnpFirmware, snp),
            (Component::Microcode, microcode),
        ]
    }

    #[test]
    fn evidence_at_the_minimum_is_accepted_and_one_below_is_refused() {
        assert!(require_level(MINIMUMS, MILAN, &milan(0x1F, 0xDE)).is_ok());
        assert!(require_level(MINIMUMS, MILAN, &milan(0x20, 0xFF)).is_ok());
        assert!(require_level(MINIMUMS, MILAN, &milan(0x1E, 0xDE)).is_err());
        assert!(require_level(MINIMUMS, MILAN, &milan(0x1F, 0xDD)).is_err());
        let tdx = |n| {
            require_level(
                MINIMUMS,
                Platform::IntelTdx,
                &[(Component::TcbEvaluationDataNumber, n)],
            )
        };
        assert!(tdx(22).is_ok());
        assert!(tdx(21).is_err());
    }

    #[test]
    fn a_refusal_names_the_platform_the_reported_level_and_the_required_one() {
        let e = require_level(MINIMUMS, MILAN, &milan(0x1E, 0xDE))
            .unwrap_err()
            .to_string();
        assert!(e.contains("AMD SEV-SNP Milan B1 (EPYC 7003)"), "{e}");
        assert!(e.contains("reported SNP firmware level 30 (0x1e)"), "{e}");
        assert!(e.contains("required minimum 31 (0x1f)"), "{e}");
        assert!(e.contains("AMD-SB-3059, 2026-11-10"), "{e}");

        let e = require_level(
            MINIMUMS,
            Platform::IntelTdx,
            &[(Component::TcbEvaluationDataNumber, 20)],
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("Intel TDX"), "{e}");
        assert!(
            e.contains("reported TCB evaluation data number level 20 (0x14)"),
            "{e}"
        );
        assert!(e.contains("required minimum 22 (0x16)"), "{e}");
    }

    #[test]
    fn an_unset_level_refuses_nothing_and_a_missing_one_is_refused() {
        // Bootloader and TEE OS are unset for Milan: zero passes.
        assert!(require_level(MINIMUMS, MILAN, &milan(0x1F, 0xDE)).is_ok());
        assert!(require_level(MINIMUMS, Platform::AwsNitro, &[]).is_ok());
        assert!(require_level(MINIMUMS, Platform::NvidiaGpu, &[]).is_ok());
        // A set level the evidence does not report is not assumed met.
        let e = require_level(MINIMUMS, MILAN, &[(Component::SnpFirmware, 0x1F)])
            .unwrap_err()
            .to_string();
        assert!(e.contains("reports no microcode level"), "{e}");
    }

    #[test]
    fn a_cpu_the_table_does_not_know_is_refused_only_while_the_table_is_in_force() {
        let unknown = Platform::AmdSevSnp {
            family: 0x19,
            model: 0x01,
            stepping: 0,
        };
        let e = require_level(MINIMUMS, unknown, &milan(0xFF, 0xFF))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("AMD SEV-SNP CPU family 0x19 model 0x01 stepping 0"),
            "{e}"
        );
        assert!(require_level(NOT_IN_FORCE, unknown, &[]).is_ok());
        assert!(require_level(NOT_IN_FORCE, MILAN, &milan(0, 0)).is_ok());
    }

    #[test]
    fn debug_is_refused_by_name() {
        assert!(require_debug_disabled("AMD SEV-SNP", false).is_ok());
        let e = require_debug_disabled("AMD SEV-SNP", true)
            .unwrap_err()
            .to_string();
        assert!(e.contains("AMD SEV-SNP: debug is enabled"), "{e}");
    }

    /// Each platform appears once, every set value names a dated vendor
    /// document, and every unset one says it is unset.
    #[test]
    fn the_table_lists_each_platform_once_with_a_source_for_every_value() {
        for (i, row) in MINIMUMS.iter().enumerate() {
            assert!(
                MINIMUMS[..i].iter().all(|m| m.platform != row.platform),
                "{} twice",
                row.name
            );
            assert!(!row.levels.is_empty(), "{}", row.name);
            for level in row.levels {
                match level.at_least {
                    Some(_) => assert!(level.source.contains("202"), "{}", row.name),
                    None => assert!(level.source.starts_with("unset"), "{}", row.name),
                }
            }
        }
        for platform in [
            Platform::IntelTdx,
            Platform::IntelSgx,
            Platform::AwsNitro,
            Platform::NvidiaGpu,
        ] {
            assert!(MINIMUMS.iter().any(|m| m.platform == platform));
        }
    }
}
