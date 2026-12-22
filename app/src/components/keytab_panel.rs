use crate::components::kerberos_page::not_https_warning;
use yew::prelude::*;

/// A keytab the server issued once: its download, kept only in this page's state.
#[derive(Clone, PartialEq)]
pub struct IssuedKeytab {
    pub principal: String,
    pub kvno: i64,
    pub enctypes: Vec<String>,
    pub keytab_base64: String,
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub keytab: IssuedKeytab,
    /// Issued by a rotate: the principal existed before.
    #[prop_or_default]
    pub rotated: bool,
    pub on_done: Callback<()>,
}

/// `host/nas.example.com@REALM` downloads as `nas.example.com.host.keytab`.
pub fn file_name(principal: &str) -> String {
    let local = principal.split('@').next().unwrap_or(principal);
    match local.split_once('/') {
        Some((service, host)) => format!("{host}.{service}.keytab"),
        None => format!("{local}.keytab"),
    }
}

#[function_component(KeytabPanel)]
pub fn keytab_panel(props: &Props) -> Html {
    let downloaded = use_state_eq(|| false);
    let asked = use_state_eq(|| false);
    let keytab = &props.keytab;
    let href = format!(
        "data:application/octet-stream;base64,{}",
        keytab.keytab_base64
    );
    let name = file_name(&keytab.principal);
    let title = match props.rotated {
        true => format!("{} has new keys.", keytab.principal),
        false => format!("{} was made.", keytab.principal),
    };
    let on_download = {
        let downloaded = downloaded.clone();
        Callback::from(move |_: MouseEvent| downloaded.set(true))
    };
    let on_done = {
        let (downloaded, asked, done) = (downloaded.clone(), asked.clone(), props.on_done.clone());
        Callback::from(move |_: MouseEvent| match *downloaded || *asked {
            true => done.emit(()),
            false => asked.set(true),
        })
    };
    html! {
      <div class="card mb-3" id="keytab-panel">
        <div class="card-body">
          <h5 class="card-title">{title}</h5>
          <p><b>{"This is the only time this keytab can be downloaded."}</b></p>
          { if props.rotated { html! {
            <p class="text-warning">
              {"Install it now: until then, new tickets for this device cannot be read by it."}
            </p>
          }} else { html! {} }}
          <p>
            <a class="btn btn-primary me-3" href={href} download={name.clone()} onclick={on_download}>
              <i class="bi-download me-2"></i>
              {format!("Download {name}")}
            </a>
            <span class="text-muted">
              {format!("key version {} · {}", keytab.kvno, keytab.enctypes.join(" "))}
            </span>
          </p>
          <p class="mb-1">
            {"Install it on the device: copy it to /etc/krb5.keytab (or the service's own path), owner root, mode 0600."}
          </p>
          <p>{"Check it there with: "}<code>{"klist -kt /etc/krb5.keytab"}</code></p>
          {not_https_warning()}
          { if *asked && !*downloaded { html! {
            <div class="alert alert-warning">
              {"The keytab was not downloaded. Once you leave, it cannot be shown again: press Done again to leave anyway."}
            </div>
          }} else { html! {} }}
          <button type="button" class="btn btn-secondary" onclick={on_done}>{"Done"}</button>
        </div>
      </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_download_is_named_after_the_host_then_the_service() {
        assert_eq!(
            [
                file_name("host/nas.example.com@EXAMPLE.COM"),
                file_name("nfs/nas.example.com"),
            ],
            ["nas.example.com.host.keytab", "nas.example.com.nfs.keytab"]
        );
    }
}
