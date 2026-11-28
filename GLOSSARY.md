# Glossary — Secure Input Validation in Python

A fuller glossary for the terms used in this project. The README has a
short glossary; this file adds the terms that come up when you follow
an attack through a real system, with a bit more detail on each one.

## A–C

**Canonicalisation** — Reducing input to one standard form before
checking it. The same path can be spelled many ways (`./a/../b`,
`a//b`, encoded characters); if you check one spelling and use another,
an attacker slips through. Normalise first, then validate.

**Command injection** — Smuggling operating-system commands inside
user input that gets passed to a shell. Like SQL injection, but the
"code" is a shell command. The fix is the same idea: never build a
command string from user input; call programs with a list of arguments
instead.

**Content Security Policy (CSP)** — A header a web server sends telling
the browser which sources scripts, styles, and images may come from.
Even if an attacker smuggles a script into a page, a good CSP can stop
the browser running it. It is a second layer behind output encoding,
not a replacement for it.

**CSRF (cross-site request forgery)** — Tricking a logged-in user's
browser into making a request they did not intend — for example, a
hidden form on a malicious page that submits "change my email" to a
site the user is logged into. The browser sends the session cookie
automatically, so the site thinks the user asked for it. The defence is
a per-form token the attacker cannot guess.

## D–O

**DOM-based XSS** — An XSS attack where the script never touches the
server at all: JavaScript on the page reads something from the URL or
the page itself and writes it into the page unsafely. Escaping on the
server does not help here; the fix is safe JavaScript (use
`textContent`, never `innerHTML`, with user data).

**Encoded input** — The same characters written in another form:
`%3Cscript%3E` instead of `<script>`, or `&#60;` instead of `<`. A
validator that only looks for the plain spelling misses these. That is
why validation should happen after decoding, and why output encoding
is the reliable defence.

**ORM (object-relational mapper)** — A library that lets code talk to a
database through objects instead of writing SQL by hand. Most ORMs use
parameterised queries automatically, which removes a whole class of SQL
injection mistakes — as long as you do not write raw SQL inside them.

**Prepared statement** — Another name for a parameterised query: the
database prepares the query's shape first, and the input is bound to
it later as data. Same defence as in Part 2 of the README, different
name; databases and languages each pick one.

## R–S

**ReDoS (regular expression denial of service)** — A badly written
regex that takes an extremely long time on a crafted input, hanging the
program. Validation regexes run on attacker-controlled input, so a slow
regex is a denial-of-service hole. Keep patterns simple, and test them
with long, weird inputs.

**Reflected XSS** — An XSS attack where the malicious script is in the
request itself (usually a link) and the server prints it straight back
in the response. The victim has to click the link, which is why these
attacks usually arrive as phishing messages.

**Second-order SQL injection** — An attack where the malicious input is
stored safely the first time (it passes validation, because it looks
harmless), and only becomes dangerous later, when another part of the
system uses the stored value in a query without parameterising it.
Stored data is still untrusted data.

**Shell injection** — See command injection. The two names are used for
the same thing.

**Stored XSS** — An XSS attack where the script is saved in the system
(for example, in a comment or a username) and runs for everyone who
views that page later. Worse than reflected XSS, because the attacker
only has to plant it once and every visitor is affected.

## T–Z

**Taint tracking** — Following untrusted data through a program, from
where it enters to where it is used. Some languages and tools do this
automatically and warn when tainted data reaches a dangerous place
(a query, a shell, a page) without being cleaned first. The idea is
worth knowing even without a tool: ask of every value, "where did this
come from, and has it been checked?"

**Validation vs sanitisation** — Validation rejects input that does
not fit the rules. Sanitisation tries to clean input up so it fits.
Validation is the stronger habit: cleaning can be bypassed (an attacker
finds a spelling you did not clean), and it can also corrupt legitimate
input. Sanitize as a second layer, validate as the first.

**WAF (web application firewall)** — A filter in front of a web
application that blocks requests matching known attack patterns. It
catches a lot of noise, but it is not a substitute for fixing the code:
attackers find ways around pattern filters, and the filter cannot know
your application's own logic.
