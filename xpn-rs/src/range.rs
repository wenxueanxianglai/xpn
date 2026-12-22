//! D04 version range normalization and static intersection (xpn-version-range-v1).

use crate::xpkg::{Result, XpkgError};

pub type Version = (u64, u64, u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounds {
    pub lower: Option<Version>,
    pub lower_inclusive: bool,
    pub upper: Option<Version>,
    pub upper_inclusive: bool,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            lower: None,
            lower_inclusive: false,
            upper: None,
            upper_inclusive: false,
        }
    }
}

impl Bounds {
    pub fn is_empty(&self) -> bool {
        if let (Some(lower), Some(upper)) = (self.lower, self.upper) {
            if lower > upper {
                return true;
            }
            if lower == upper && !(self.lower_inclusive && self.upper_inclusive) {
                return true;
            }
        }
        false
    }

    pub fn intersect(&self, other: &Bounds) -> Bounds {
        let (lower, lower_inclusive) = match (self.lower, other.lower) {
            (None, None) => (None, false),
            (Some(value), None) if self.lower_inclusive => (Some(value), true),
            (Some(value), None) => (Some(value), false),
            (None, Some(value)) => (Some(value), other.lower_inclusive),
            (Some(a), Some(b)) => {
                if a > b {
                    (Some(a), self.lower_inclusive)
                } else if b > a {
                    (Some(b), other.lower_inclusive)
                } else {
                    (Some(a), self.lower_inclusive && other.lower_inclusive)
                }
            }
        };
        let (upper, upper_inclusive) = match (self.upper, other.upper) {
            (None, None) => (None, false),
            (Some(value), None) if self.upper_inclusive => (Some(value), true),
            (Some(value), None) => (Some(value), false),
            (None, Some(value)) => (Some(value), other.upper_inclusive),
            (Some(a), Some(b)) => {
                if a < b {
                    (Some(a), self.upper_inclusive)
                } else if b < a {
                    (Some(b), other.upper_inclusive)
                } else {
                    (Some(a), self.upper_inclusive && other.upper_inclusive)
                }
            }
        };
        Bounds {
            lower,
            lower_inclusive,
            upper,
            upper_inclusive,
        }
    }

    pub fn contains(&self, value: Version) -> bool {
        if self.is_empty() {
            return false;
        }
        if let Some(lower) = self.lower {
            if value < lower || (value == lower && !self.lower_inclusive) {
                return false;
            }
        }
        if let Some(upper) = self.upper {
            if value > upper || (value == upper && !self.upper_inclusive) {
                return false;
            }
        }
        true
    }

    pub fn canonical(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        if let (Some(lower), Some(upper)) = (self.lower, self.upper) {
            if lower == upper && self.lower_inclusive && self.upper_inclusive {
                return format!("=={}", format_version(lower));
            }
        }
        let mut tokens = Vec::new();
        if let Some(lower) = self.lower {
            tokens.push(format!(
                "{}{}",
                if self.lower_inclusive { ">=" } else { ">" },
                format_version(lower)
            ));
        }
        if let Some(upper) = self.upper {
            tokens.push(format!(
                "{}{}",
                if self.upper_inclusive { "<=" } else { "<" },
                format_version(upper)
            ));
        }
        tokens.join(" ")
    }
}

fn format_version(value: Version) -> String {
    format!("{}.{}.{}", value.0, value.1, value.2)
}

pub fn parse_version(text: &str) -> Result<Version> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 3 {
        return Err(XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("版本必须为 x.y.z: {:?}", text)));
    }
    let mut parsed = [0u64; 3];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("版本必须为 x.y.z: {:?}", text)));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("版本分量不得含前导零: {:?}", text)));
        }
        parsed[index] = part
            .parse()
            .map_err(|_| XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("版本分量超出范围: {:?}", text)))?;
    }
    Ok((parsed[0], parsed[1], parsed[2]))
}

fn parse_token(token: &str) -> Result<Bounds> {
    const OPERATORS: [&str; 6] = [">=", "<=", ">", "<", "^", "~"];
    let mut op = "==";
    let mut rest = token;
    for candidate in OPERATORS {
        if let Some(value) = token.strip_prefix(candidate) {
            op = candidate;
            rest = value;
            break;
        }
    }
    if let Some(value) = rest.strip_prefix("==") {
        if op == "==" {
            rest = value;
        }
    }
    let bound = parse_version(rest)?;
    Ok(match op {
        "==" => Bounds {
            lower: Some(bound),
            lower_inclusive: true,
            upper: Some(bound),
            upper_inclusive: true,
        },
        ">=" => Bounds {
            lower: Some(bound),
            lower_inclusive: true,
            ..Bounds::default()
        },
        ">" => Bounds {
            lower: Some((bound.0, bound.1, bound.2 + 1)),
            lower_inclusive: true,
            ..Bounds::default()
        },
        "<=" => Bounds {
            upper: Some(bound),
            upper_inclusive: true,
            ..Bounds::default()
        },
        "<" => Bounds {
            upper: Some(bound),
            upper_inclusive: false,
            ..Bounds::default()
        },
        "^" => Bounds {
            lower: Some(bound),
            lower_inclusive: true,
            upper: Some(if bound.0 > 0 {
                (bound.0 + 1, 0, 0)
            } else {
                (0, bound.1 + 1, 0)
            }),
            upper_inclusive: false,
        },
        "~" => Bounds {
            lower: Some(bound),
            lower_inclusive: true,
            upper: Some((bound.0, bound.1 + 1, 0)),
            upper_inclusive: false,
        },
        _ => unreachable!(),
    })
}

pub fn range_bounds(text: &str) -> Result<Bounds> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(Bounds::default());
    }
    let mut bounds = Bounds {
        lower: None,
        lower_inclusive: false,
        upper: None,
        upper_inclusive: false,
    };
    for token in tokens {
        let piece = parse_token(token)?;
        if piece.is_empty() {
            return Err(XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("range token 为空区间: {}", token)));
        }
        bounds = bounds.intersect(&piece);
        if bounds.is_empty() {
            return Err(XpkgError::new_categorized("E_RANGE_INVALID", "range", format!("range 交集为空: {:?}", text)));
        }
    }
    Ok(bounds)
}

pub fn normalize_range(text: &str) -> Result<String> {
    Ok(range_bounds(text)?.canonical())
}

pub fn range_satisfies(version: &str, range: &str) -> bool {
    let Ok(value) = parse_version(version) else {
        return false;
    };
    let Ok(bounds) = range_bounds(range) else {
        return false;
    };
    bounds.contains(value)
}

pub fn intersect_ranges<I, S>(ranges: I) -> Result<(bool, String)>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut bounds = Bounds {
        lower: None,
        lower_inclusive: false,
        upper: None,
        upper_inclusive: false,
    };
    for text in ranges {
        let bounds_for_range = range_bounds(text.as_ref())?;
        bounds = bounds.intersect(&bounds_for_range);
        if bounds.is_empty() {
            return Ok((false, String::new()));
        }
    }
    Ok((true, bounds.canonical()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingExpectedError {
    NamedMismatch,
    Normalize(String),
    Intersect(String),
    Unsatisfiable(Vec<String>),
}

/// resolve 与 preflight 共用的系统环境 expected_version 归一化规则。
pub fn expected_binding_version(
    version_kind: &str,
    ranges: &[String],
) -> std::result::Result<String, BindingExpectedError> {
    if version_kind == "named" {
        let unique: std::collections::BTreeSet<String> = ranges
            .iter()
            .map(|raw| raw.trim().to_string())
            .collect();
        if unique.len() > 1 {
            return Err(BindingExpectedError::NamedMismatch);
        }
        return Ok(unique.into_iter().next().unwrap_or_default());
    }
    let mut normalized = Vec::new();
    for raw in ranges {
        normalized.push(
            normalize_range(raw)
                .map_err(|error| BindingExpectedError::Normalize(error.message))?,
        );
    }
    let (satisfiable, canonical) = intersect_ranges(&normalized)
        .map_err(|error| BindingExpectedError::Intersect(error.message))?;
    if !satisfiable {
        return Err(BindingExpectedError::Unsatisfiable(normalized));
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_range_normalization() {
        let cases = [
            (">=1.2.0 <3.0.0", ">=1.2.0 <3.0.0"),
            (">1.2.3", ">=1.2.4"),
            (">=1.0.0 >=1.0.0 <2.0.0", ">=1.0.0 <2.0.0"),
            ("^1.2.3", ">=1.2.3 <2.0.0"),
            ("^0.2.3", ">=0.2.3 <0.3.0"),
            ("~1.2.3", ">=1.2.3 <1.3.0"),
            ("==1.2.3", "==1.2.3"),
            ("  ", ""),
        ];
        for (raw, canonical) in cases {
            assert_eq!(normalize_range(raw).unwrap(), canonical);
        }
    }

    #[test]
    fn golden_range_intersections() {
        let cases = [
            (vec![">=1.2.0 <3.0.0", ">=2.0.0"], (true, ">=2.0.0 <3.0.0")),
            (vec![">=2.0.0", "<2.0.0"], (false, "")),
            (vec!["^1.2.3", "~1.2.0"], (true, ">=1.2.3 <1.3.0")),
            (vec![">1.2.3", "<=1.2.4"], (true, "==1.2.4")),
        ];
        for (ranges, expected) in cases {
            let result = intersect_ranges(ranges).unwrap();
            assert_eq!(result, (expected.0, expected.1.to_string()));
        }
    }

    #[test]
    fn binding_expected_version_named_and_semver() {
        let named = vec!["v1".to_string(), " v1 ".to_string()];
        assert_eq!(expected_binding_version("named", &named), Ok("v1".to_string()));
        assert_eq!(
            expected_binding_version("named", &["a".into(), "b".into()]),
            Err(BindingExpectedError::NamedMismatch)
        );
        assert_eq!(
            expected_binding_version("semver", &[">=1.0.0 <2.0.0".into(), ">=1.5.0".into()]),
            Ok(">=1.5.0 <2.0.0".to_string())
        );
        assert_eq!(
            expected_binding_version("semver", &[">=2.0.0".into(), "<2.0.0".into()]),
            Err(BindingExpectedError::Unsatisfiable(vec![">=2.0.0".into(), "<2.0.0".into()]))
        );
        assert!(matches!(
            expected_binding_version("semver", &["bad-range".into()]),
            Err(BindingExpectedError::Normalize(_))
        ));
    }
}
