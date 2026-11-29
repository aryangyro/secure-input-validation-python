# Frequently Asked Questions — Secure Input Validation

Short answers to the questions that come up most often when people read
this project or try to use the ideas in their own code. If your question
is not here, check `COMMON_MISTAKES.md` — the two files cover different
ground on purpose.

## 1. Why allow-list instead of deny-list?

A deny-list bans the bad inputs you can think of. An allow-list only
permits the inputs you expect, and rejects everything else. Attackers are
creative — there is always a bad input you forgot to ban, a new encoding,
or a character you did not consider. With an allow-list, a new attack
still has to look like a valid input to get through, which is much
harder. Deny-lists have their place (for example, blocking a known
attack string in a log), but they should never be the only check on
input that reaches the database or the browser.

## 2. My regex checks the email shape — is that enough?

No. A regex checks shape, not safety. `bad<script>@x.com` matches most
email regexes, and if that string is later printed into a web page
unescaped, you have an XSS hole. That is why `valid_email()` in this
project also rejects `<` and `>` outright, and checks the domain
separately (no leading dot, no `..`, no trailing dot). Shape is one
layer; the extra checks are the others. Validation works best in layers.

## 3. The browser already validates the form — why validate again on the server?

Because anything the browser does can be bypassed. A user can turn off
JavaScript, edit the page in dev tools, or send a request directly with
`curl` and skip your form entirely. Client-side validation is a
convenience for honest users — it gives them a fast error message. It is
not a security control. The server is the last line of defence, so the
server must check everything again, from scratch.

## 4. Why are parameterised queries safe when string-built queries are not?

When you build a query by pasting user input into the SQL string, the
database cannot tell where your query ends and the attacker's input
begins — `' OR '1'='1` becomes part of the query itself. A parameterised
query sends the SQL and the data separately, so the database treats the
input as a value, never as code. The same input that breaks the
string-built version does nothing to the parameterised one. There is no
escaping trick that is as reliable as this separation.

## 5. I escaped the output with `html.escape` — am I done with XSS?

Mostly, for text shown inside normal HTML. But escaping is
context-dependent: text inside an HTML attribute, inside a `<script>`
block, or inside a URL needs different handling, and `html.escape` alone
does not cover those. The rule is simple — escape for the exact place the
data will land. If you are not sure which context you are in, that is
the moment to stop and check, because guessing wrong is how stored XSS
happens.

## 6. When should I use `random` and when `secrets`?

Use `random` for things nobody can profit from predicting — shuffling a
playlist, picking a sample, running a simulation. Use `secrets` for
anything security-related: session tokens, password-reset links, CSRF
tokens, one-time codes. `random` is seeded from the clock and its output
can be predicted if an attacker sees enough of it; `secrets` draws from
the operating system's cryptographic randomness, which is designed so
that seeing past output tells you nothing about the next value.

## 7. How much entropy does a token actually need?

A rough rule: 128 bits of entropy is the standard target for a session
token — that is 22 characters from a base64 alphabet, or 32 hex
characters. The demo uses 32 bytes (256 bits), which is more than
enough and costs nothing. The mistake is not the length, it is the
source: a 64-character token from `random` can be weaker than a
22-character token from `secrets`, because entropy is about
unpredictability, not length.

## 8. Should error messages tell the user what went wrong?

Tell them enough to fix their own mistake, and no more. "That email
address does not look right" is fine. "No user with that email exists"
is a leak — it lets an attacker enumerate accounts. "Invalid username or
password" is deliberately vague, and that vagueness is the point. The
same rule applies to validation errors in general: helpful to the user,
useless to an attacker.
