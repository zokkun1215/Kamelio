//! `#[command]` と `generate_handler!` の代替(kamelio-tauri-shim 用)。

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{parse_macro_input, FnArg, ItemFn, Pat, Path, ReturnType, Token, Type};

/// snake_case → camelCase(Tauri の既定の引数名変換と同じ)。
fn camel(name: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for (i, c) in name.trim_start_matches('_').chars().enumerate() {
        if c == '_' {
            upper = i > 0;
            continue;
        }
        if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn last_segment(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

/// 元の関数を残し、JSON の引数で呼ぶ包み `__web_cmd_<名前>` を足す。
#[proc_macro_attribute]
pub fn command(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let func = parse_macro_input!(item as ItemFn);
    let name = &func.sig.ident;
    let vis = &func.vis;
    let wrapper = format_ident!("__web_cmd_{}", name);
    let mut lets = Vec::new();
    let mut call_args = Vec::new();
    for (i, input) in func.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pt) = input else {
            return syn::Error::new_spanned(input, "commands cannot take self")
                .to_compile_error()
                .into();
        };
        let var = format_ident!("__a{}", i);
        let ty = &pt.ty;
        let kind = last_segment(ty);
        let stmt = match kind.as_deref() {
            Some("State") => quote! { let #var = ::tauri::Manager::state(__app); },
            Some("AppHandle") => quote! { let #var = __app.clone(); },
            _ => {
                let Pat::Ident(pi) = &*pt.pat else {
                    return syn::Error::new_spanned(&pt.pat, "command arguments must be plain identifiers")
                        .to_compile_error()
                        .into();
                };
                let key = camel(&pi.ident.to_string());
                quote! { let #var: #ty = ::tauri::__arg(__args, #key)?; }
            }
        };
        lets.push(stmt);
        call_args.push(var);
    }
    let is_result = match &func.sig.output {
        ReturnType::Type(_, ty) => last_segment(ty).as_deref() == Some("Result"),
        ReturnType::Default => false,
    };
    let finish = if is_result {
        quote! { ::tauri::__result(__r) }
    } else {
        quote! { ::tauri::__ok(__r) }
    };
    let expanded = quote! {
        #func

        #[doc(hidden)]
        #[allow(clippy::unit_arg, clippy::let_unit_value)]
        #vis fn #wrapper(
            __app: &::tauri::AppHandle,
            __args: &::tauri::__serde_json::Value,
        ) -> ::core::result::Result<::tauri::__serde_json::Value, ::std::string::String> {
            #(#lets)*
            let __r = #name(#(#call_args),*);
            #finish
        }
    };
    expanded.into()
}

struct Paths(Punctuated<Path, Token![,]>);

impl Parse for Paths {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        Ok(Paths(Punctuated::parse_terminated(input)?))
    }
}

/// コマンド名(パスの末尾)から包みを呼ぶ振り分け関数を作る。
#[proc_macro]
pub fn generate_handler(input: TokenStream) -> TokenStream {
    let Paths(paths) = parse_macro_input!(input as Paths);
    let mut arms = Vec::new();
    for p in paths.iter() {
        let mut wp = p.clone();
        let Some(last) = wp.segments.last_mut() else {
            continue;
        };
        let cmd = last.ident.to_string();
        last.ident = format_ident!("__web_cmd_{}", last.ident);
        arms.push(quote! { #cmd => ::core::option::Option::Some(#wp(__app, __args)), });
    }
    quote! {
        {
            fn __handler(
                __cmd: &str,
                __app: &::tauri::AppHandle,
                __args: &::tauri::__serde_json::Value,
            ) -> ::core::option::Option<::core::result::Result<::tauri::__serde_json::Value, ::std::string::String>> {
                match __cmd {
                    #(#arms)*
                    _ => ::core::option::Option::None,
                }
            }
            __handler as ::tauri::Handler
        }
    }
    .into()
}
