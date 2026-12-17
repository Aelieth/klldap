use yew::prelude::*;

/// How a state stands, as the colour of the dot before its words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Good,
    Attention,
    Off,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Self::Good => "text-success",
            Self::Attention => "text-warning",
            Self::Off => "text-secondary",
        }
    }
}

/// One state: a coloured dot, the word for it, and a quiet line of detail under it. The dot alone
/// is coloured, so the words read on either theme and never depend on the colour.
pub fn state_line(tone: Tone, word: &str, detail: Html) -> Html {
    html! {
      <div>
        <span class={tone.class()} aria-hidden="true">{"● "}</span>{word}
        <div class="text-muted small">{detail}</div>
      </div>
    }
}

/// One cell of a status strip: what it is, how it stands, and the buttons that change it. The
/// buttons stand at the foot of the cell, so they share one line across the strip.
pub fn strip_cell(name: &str, state: Html, actions: Html) -> Html {
    html! {
      <div class="col-6 col-md-4 col-xl d-flex flex-column">
        <div class="text-muted small">{name}</div>
        <div class="mb-2">{state}</div>
        <div class="mt-auto d-flex flex-wrap gap-2">{actions}</div>
      </div>
    }
}

/// The strip under a page's title: the state of one thing and the actions on it, in one place.
pub fn status_strip(cells: Html) -> Html {
    html! {
      <div class="card mb-4">
        <div class="card-body">
          <div class="row g-3">{cells}</div>
        </div>
      </div>
    }
}
