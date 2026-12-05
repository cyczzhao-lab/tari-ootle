//   Copyright 2026 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

//! Extract rustdoc comments from public functions of a template module.
//!
//! Parses a Rust source file with `syn`, locates the `#[template]` `mod` block,
//! finds its public template type, and walks `impl` blocks for that type
//! collecting `pub fn` items together with any `///` / `#[doc = "..."]` attributes.

use std::{fs, path::Path};

use syn::{Token, ext::IdentExt, punctuated::Punctuated};
use tari_ootle_template_metadata::FunctionDoc;

/// Read the given source file and return one [`FunctionDoc`] per public template function.
///
/// Returns an empty vec if the file contains no `#[template]` mod or no eligible public functions.
pub fn extract_function_docs(source: &Path) -> Result<Vec<FunctionDoc>, DocExtractError> {
    let content = fs::read_to_string(source).map_err(|e| DocExtractError::Io {
        path: source.to_path_buf(),
        source: e,
    })?;
    let file = syn::parse_file(&content).map_err(|e| DocExtractError::Parse {
        path: source.to_path_buf(),
        source: e,
    })?;
    Ok(extract_from_file(&file))
}

fn extract_from_file(file: &syn::File) -> Vec<FunctionDoc> {
    file.items
        .iter()
        .find_map(|item| match item {
            syn::Item::Mod(m) if !is_cfg_test(&m.attrs) && has_template_attr(&m.attrs) => Some(extract_from_mod(m)),
            _ => None,
        })
        .unwrap_or_default()
}

fn has_template_attr(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().segments.last().is_some_and(|seg| seg.ident == "template"))
}

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        attr.parse_args::<syn::Meta>().is_ok_and(|meta| meta_is_cfg_test(&meta))
    })
}

fn meta_is_cfg_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
            .is_ok_and(|items| items.iter().any(meta_is_cfg_test)),
        syn::Meta::List(list) if list.path.is_ident("any") => list
            .parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
            .is_ok_and(|items| !items.is_empty() && items.iter().all(meta_is_cfg_test)),
        _ => false,
    }
}

fn self_ty_matches(ty: &syn::Type, template_name: &syn::Ident) -> bool {
    match ty {
        syn::Type::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|ident| ident.unraw() == template_name.unraw()),
        syn::Type::Group(group) => self_ty_matches(&group.elem, template_name),
        syn::Type::Paren(paren) => self_ty_matches(&paren.elem, template_name),
        _ => false,
    }
}

fn is_stateless_template(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .filter(|attr| attr.path().segments.last().is_some_and(|seg| seg.ident == "template"))
        .any(|attr| {
            attr.parse_args_with(Punctuated::<syn::Ident, Token![,]>::parse_terminated)
                .is_ok_and(|flags| flags.iter().any(|flag| flag == "stateless"))
        })
}

fn extract_from_mod(m: &syn::ItemMod) -> Vec<FunctionDoc> {
    let Some((_, items)) = &m.content else {
        return Vec::new();
    };

    if is_stateless_template(&m.attrs) {
        return items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Fn(f) if !is_cfg_test(&f.attrs) && matches!(f.vis, syn::Visibility::Public(_)) => {
                    Some(FunctionDoc {
                        name: f.sig.ident.to_string(),
                        doc: extract_doc_lines(&f.attrs),
                    })
                },
                _ => None,
            })
            .collect();
    }

    // The template name is taken from the first public non-test struct or enum (mirrors template_macros).
    let Some(template_name) = items.iter().find_map(|item| match item {
        syn::Item::Struct(s) if !is_cfg_test(&s.attrs) && matches!(s.vis, syn::Visibility::Public(_)) => Some(&s.ident),
        syn::Item::Enum(e) if !is_cfg_test(&e.attrs) && matches!(e.vis, syn::Visibility::Public(_)) => Some(&e.ident),
        _ => None,
    }) else {
        return Vec::new();
    };

    items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Impl(impl_block)
                if !is_cfg_test(&impl_block.attrs) &&
                    impl_block.trait_.is_none() &&
                    self_ty_matches(&impl_block.self_ty, template_name) =>
            {
                Some(&impl_block.items)
            },
            _ => None,
        })
        .flatten()
        .filter_map(|impl_item| match impl_item {
            syn::ImplItem::Fn(f) if !is_cfg_test(&f.attrs) && matches!(f.vis, syn::Visibility::Public(_)) => Some(f),
            _ => None,
        })
        .map(|f| FunctionDoc {
            name: f.sig.ident.to_string(),
            doc: extract_doc_lines(&f.attrs),
        })
        .collect()
}

fn extract_doc_lines(attrs: &[syn::Attribute]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("doc") {
            continue;
        }
        let syn::Meta::NameValue(nv) = &attr.meta else {
            continue;
        };
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s), ..
        }) = &nv.value
        else {
            continue;
        };
        let raw = s.value();
        for line in raw.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            // Rustdoc strips one leading space if present, matching `///  text` -> ` text`.
            let trimmed = line.strip_prefix(' ').unwrap_or(line);
            lines.push(trimmed.to_string());
        }
    }
    lines.join("\n")
}

#[derive(Debug, thiserror::Error)]
pub enum DocExtractError {
    #[error("Failed to read template source '{path}': {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Failed to parse template source '{path}': {source}")]
    Parse {
        path: std::path::PathBuf,
        #[source]
        source: syn::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> Vec<FunctionDoc> {
        let file = syn::parse_file(src).unwrap();
        extract_from_file(&file)
    }

    #[test]
    fn extracts_single_function_doc() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    /// Mint a new token.
                    pub fn mint() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "mint");
        assert_eq!(out[0].doc, "Mint a new token.");
    }

    #[test]
    fn joins_multi_line_doc() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    /// First line.
                    /// Second line.
                    pub fn foo() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out[0].doc, "First line.\nSecond line.");
    }

    #[test]
    fn skips_non_public_functions() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    /// public
                    pub fn pub_fn() {}
                    /// private
                    fn priv_fn() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "pub_fn");
    }

    #[test]
    fn includes_function_with_no_doc() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    pub fn no_docs() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "no_docs");
        assert_eq!(out[0].doc, "");
    }

    #[test]
    fn ignores_impls_of_other_types() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                pub struct Helper;
                impl Helper {
                    /// not a template fn
                    pub fn other() {}
                }
                impl Tpl {
                    /// is a template fn
                    pub fn here() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "here");
    }

    #[test]
    fn ignores_trait_impls() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Default for Tpl {
                    fn default() -> Self { Tpl }
                }
                impl Tpl {
                    /// real fn
                    pub fn real() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "real");
    }

    #[test]
    fn returns_empty_when_no_template_mod() {
        let src = r#"
            pub struct NotATemplate;
            impl NotATemplate {
                pub fn foo() {}
            }
        "#;
        let out = parse(src);
        assert!(out.is_empty());
    }

    #[test]
    fn preserves_source_order() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    pub fn a() {}
                    pub fn b() {}
                    pub fn c() {}
                }
            }
        "#;
        let out = parse(src);
        let names: Vec<_> = out.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["a", "b", "c"]);
    }

    #[test]
    fn extracts_stateless_template_functions() {
        let src = r#"
            #[template(stateless, skip_cbor_derives)]
            mod stateless_tpl {
                pub struct HelperData;
                impl HelperData {
                    /// helper method, not a template function
                    pub fn helper() {}
                }

                /// Stateless entry point.
                pub fn execute() {}

                fn internal() {}
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "execute");
        assert_eq!(out[0].doc, "Stateless entry point.");
    }

    #[test]
    fn strips_leading_space_on_each_line_of_multiline_doc_attr() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct Tpl;
                impl Tpl {
                    #[doc = " Line one.\n Line two."]
                    pub fn block_doc() {}
                }
            }
        "#;
        let out = parse(src);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].doc, "Line one.\nLine two.");
    }

    #[test]
    fn ignores_cfg_test_modules_structs_impls_and_functions() {
        let stateful = r#"
            #[cfg(test)]
            #[template]
            mod test_only_mod {
                pub struct Fake;
                impl Fake {
                    pub fn fake() {}
                }
            }

            #[template]
            mod real_mod {
                #[cfg(test)]
                pub struct TestFixture;

                pub struct RealTpl;

                #[cfg(test)]
                impl RealTpl {
                    pub fn impl_test_helper(&self) {}
                }

                impl RealTpl {
                    /// Mint tokens.
                    pub fn mint(&mut self) {}

                    #[cfg(test)]
                    pub fn fn_test_helper(&self) {}

                    #[cfg(all(unix, test))]
                    pub fn unix_test_helper(&self) {}
                }
            }
        "#;
        let out = parse(stateful);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "mint");
        assert_eq!(out[0].doc, "Mint tokens.");

        let stateless = r#"
            #[template(stateless)]
            mod stateless_mod {
                #[cfg(test)]
                pub fn test_entry() {}

                /// Production entry.
                pub fn run() {}
            }
        "#;
        let stateless_out = parse(stateless);
        assert_eq!(stateless_out.len(), 1);
        assert_eq!(stateless_out[0].name, "run");
    }

    #[test]
    fn extracts_functions_when_self_ty_is_parenthesized_or_raw_ident() {
        let src = r#"
            #[template]
            mod tpl {
                pub struct r#Match;

                impl Match {
                    /// Start match.
                    pub fn start() {}
                }

                impl (r#Match) {
                    /// Finish match.
                    pub fn finish(&mut self) {}
                }
            }
        "#;
        let out = parse(src);
        let names: Vec<_> = out.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["start", "finish"]);
    }
}
