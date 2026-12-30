# Reviewing email matches in code

The rules can mask code like `result=-(x@np.array(v@obj.matrix_world)[1])`. The address-shaped substring is valid enough to keep private. The optional classifier suggests individual occurrences for human review. It never exempts a match, restores text, or changes the privacy model's input.

## How it works

The CLI and browser use the same vocabulary, decision cutoff and 4,096 signed byte weights. The data lives in `EMAIL_CONTEXT` in `cli/commontraces.py` so the CLI remains a single Python file. The server embeds it in the contribution form. Inference runs locally, with no external model download. The browser loads the small scoring module only if requested. A module load failure leaves the normal redaction path available.

Each input is the text immediately before and after a match, within the same decoded string. Each side is limited to 512 Unicode code points and the current line plus eight adjacent lines. The candidate itself is omitted. Punctuation and a small fixed vocabulary keep their own symbols. Other identifiers, digit runs and non-ASCII runs collapse to generic symbols.

Binary features include one- to three-symbol sequences grouped by side and distance, prefixes adjacent to the match, and pairs across it. FNV-1a maps the feature strings to 4,096 positions. Each position contributes once. The integer cutoff of 753 corresponds to a logistic score of at least 0.99 with scale 0.00728449308966333 and bias -0.8886214659926192. The score is uncalibrated. Empty lines and immediate `mailto:`, `MAILTO=` and `user.email=` prefixes suppress hints.

## Provenance and limits

The weights come from a local experiment using reviewed coding-session contexts, a snapshot of [public CommonTraces data](https://commontraces.org/download-data), adapted examples from public programming documentation and source code, and synthetic code and contact templates. The fixed training set had 2,475 contexts, mostly synthetic. Training used weighted logistic regression with AdaGrad and symmetric INT8 quantization. The SHA-256 of the decoded weights is `cbcbd39b5ab9fdb3b8aab9cab3c9d20a7d1216879bd82215927c193b01e68f19`.

Labels came from structural cues, model-assisted review and manual checks. A previous labeling heuristic mistook the word EMAIL inside earlier placeholders for evidence of contact information. Matching a redacted snippet against the [Monaco Postiats keyword list](https://github.com/microsoft/monaco-editor/blob/v0.52.2/src/basic-languages/postiats/postiats.ts#L294-L353) resolved five such labels. Seven uncertain examples were excluded from training.

In five-fold evaluation grouped by 191 sources, retrained models flagged 306 of 355 code contexts and 0 of 196 protected contexts. The separate fixed split flagged 71 of 117 code contexts and 0 of 166 protected contexts. These evaluations overlap. They measure decisions on selected contexts, before accounting for candidate selection by the updated regex or the display cap. They do not measure full-session recall. The examples and labels were inspected during development. The contact-field exclusions were designed after examining false hints. No independent privacy guarantee follows from these counts.

The original session data is excluded, so training cannot be reproduced from this repository alone. Inference and the shared model can be checked with `python -m pytest cli/tests server/tests -k email`. The browser parity test uses Node.js when available.
