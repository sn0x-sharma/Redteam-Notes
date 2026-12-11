---
icon: square-code
cover: ../.gitbook/assets/amw_pc (11).jpg
coverY: 309.53058321479375
coverHeight: 342
---

# Source Code Review

**MANUAL SOURCE** **CODE REVIEW**

Detailed study notes, practical workflow & audit checklists

A practical guide to finding application-security issues by reading source code, tracing data flow, and validating suspicious patterns.

| **CORE MENTAL MODEL** Start with the application’s business context. Identify untrusted-input sources and security-sensitive sinks. Trace how data moves between them. Verify whether validation, sanitization, encoding, parameterization and authorization controls are correctly applied. |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

Based on the OWASP DevSlop Show session featuring Vicky Lee. These notes preserve the presentation’s topics and Q\&A, with clearly labelled technical clarifications and practical expansions where they make the ideas easier to apply.

_Use case: AppSec • secure code review • web/API penetration testing • bug bounty research • developer security_

## **How to use these notes**

Read Sections 1–6 to understand the method. Use Sections 7–11 as a repeatable review workflow. Keep the checklists in Sections 12–13 beside you during an actual audit. The appendices capture Q\&A, resources, and the session’s side discussions.

### **Contents**

* 1\. What manual code review is and why it matters
* 2\. Manual review vs SAST, SCA, secret scanning and DAST
* 3\. Preparation: tools, application context and prerequisites
* 4\. Finding source code when you are an external tester
* 5\. The core model: sources, sinks and data flow
* 6\. Fast triage: high-value searches
* 7\. Deep review: prioritising functions and tracing inputs
* 8\. Worked examples from the session
* 9\. Client-side, server-side and mobile review differences
* 10\. Automation and tool selection
* 11\. Staying focused and avoiding rabbit holes
* 12\. End-to-end manual code review checklist
* 13\. Vulnerability-specific review checklist
* 14\. Review worksheet and finding template
* 15\. Beginner learning path and practice exercises
* Appendix A. Audience Q\&A and additional takeaways
* Appendix B. Tools, references and session context
* Appendix C. Technical clarifications to avoid common misunderstandings

## **1. What manual code review is and why it matters**

Manual security code review is the process of examining application source code to identify insecure coding patterns, missing security controls, unsafe data flows and implementation mistakes that could become exploitable vulnerabilities.

### **1.1 Why vulnerabilities are visible in source code**

Many application-security issues are caused by insecure coding practices. The session connects common bug classes to recurring implementation mistakes:

| **Vulnerability / issue**      | **Typical coding weakness discussed**                                                                                 |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| SQL injection (SQLi)           | Untrusted input is inserted into a SQL query without safe parameterisation or appropriate validation.                 |
| Cross-site scripting (XSS)     | Input is not handled safely and output is not encoded for the context where it is rendered.                           |
| IDOR / broken access control   | The application omits or incorrectly implements authorisation checks for an object or action.                         |
| SSRF / open redirect           | The application fails to apply adequate checks to a destination, IP address, domain or redirect target.               |
| Command / code injection       | Untrusted input reaches a function that interprets or executes commands/code without adequate safeguards.             |
| Sensitive information exposure | Private data, credentials or implementation details are exposed through client assets, logs, comments or source code. |

### **1.2 Benefits for different roles**

* Developers: discover mistakes before deployment, understand how the code behaves, and build safer applications.
* Application-security engineers: assess implementation-level controls, validate scanner findings, and provide actionable remediation guidance.
* Penetration testers and bug bounty hunters: source code can reveal hidden logic, hard-coded secrets, unsafe input flows and bypass opportunities that are difficult to infer from black-box testing alone.
* Everyone: deeper knowledge of the root cause makes it easier to understand why a vulnerability exists and how security controls can be bypassed or improved.

| **KEY TAKEAWAY**The objective is not merely to spot a suspicious line. It is to understand the vulnerable mechanism: what data is controlled by whom, where it flows, what operation consumes it, which controls apply, and what impact follows. |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |

## **2. Manual review vs SAST, SCA, secret scanning and DAST**

### **2.1 Why automated scanning alone is not enough**

The session explains that automated static analysis is valuable, but no scanner is perfectly accurate. A tool may report a line as vulnerable when it is not exploitable (false positive), or miss a real vulnerability (false negative). A human reviewer is needed to understand context and verify results.

| **Approach**           | **What it examines**                                           | **Main use in this workflow**                                                      |
| ---------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Manual code review     | Source code, program logic, data flow and security controls.   | Understand context, validate findings, identify logic flaws and issues tools miss. |
| SAST                   | Custom application source or compiled code, depending on tool. | Flag suspicious coding patterns and trace selected data flows.                     |
| SCA                    | Third-party libraries, packages and dependency versions.       | Identify outdated or vulnerable components and known CVEs.                         |
| Secret scanning        | Source files, repositories, history and text patterns.         | Find API keys, passwords, access tokens, encryption keys and other secrets.        |
| DAST / dynamic testing | The running application from the outside.                      | Check whether a suspected weakness is reachable and exploitable at runtime.        |

### **2.2 The combined approach**

**1.** Run automated checks to identify likely problem areas.

**2.** Use manual review to understand the source, sink, data flow, framework behaviour and security checks.

**3.** Manually confirm whether the finding is a genuine vulnerability or a false positive.

**4.** Where appropriate and authorised, perform dynamic testing against the application to verify exploitability and impact.

**5.** Feed confirmed findings back into remediation and regression testing.

| **METAL-DETECTOR ANALOGY**Treat SAST, SCA and secret scanners like a metal detector: they point you towards potentially valuable areas. The reviewer still has to inspect the signal and determine whether it is actually a vulnerability. |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |

### **2.3 Avoid two extremes**

* Do not assume the scanner is always right. A reported pattern may be mitigated by a framework, unreachable, or used in a safe context.
* Do not reject automation and manually read every line of a huge application. That is often impractical and wastes time.
* Use tools to narrow the search space; use human reasoning to understand context and validate.

## **3. Preparation: tools, application context and prerequisites**

### **3.1 Recommended basic toolset**

| **Tool capability**              | **Why it matters**                                                          | **What to look for**                                                                    |
| -------------------------------- | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Code editor / IDE                | The review involves searching across many files and cross-referencing code. | Global search, regex search, “find references”, symbol navigation, multiple files/tabs. |
| Terminal / scripting environment | Useful for bulk searches, small experiments and checking hypotheses.        | grep/ripgrep, scripts, language runtimes, package-manager commands.                     |
| Repository / dependency viewer   | Shows application structure and third-party components.                     | Manifest files, lockfiles, dependency versions, source history.                         |
| Scanner output                   | Provides a starting list of suspicious areas.                               | SAST, SCA and secret-scanning reports; severity and evidence.                           |
| Dynamic test environment         | Helps verify whether a code-level hypothesis is exploitable.                | Local/staging environment, test accounts, logs and repeatable requests.                 |

_The presenter personally preferred Sublime Text but made clear that any editor or IDE is suitable if it supports the required workflow._

### **3.2 IDE features to prioritise**

* Global search across the entire codebase, rather than opening files one by one.
* Regular-expression (regex) search for patterns such as keys, tokens, email addresses and suspicious code constructs.
* Cross-referencing: find every use of a function, method, variable or symbol.
* Convenient navigation between callers, definitions and related files.
* Ability to inspect multiple files at once, because a vulnerability often crosses controller, service, helper and database layers.

Sublime Text example from the session: use the global-search shortcut (Command + Shift + F on macOS; Ctrl + Shift + F is commonly used on Windows/Linux) and enable the regex option when searching for patterns.

### **3.3 Understand the application before opening files**

A code review becomes much more focused when you first build a high-level map of the application. The session recommends understanding:

* Major functionality: login, authentication, authorisation, account management, sensitive data handling, database access and other critical workflows.
* User types and permission levels: who uses the application, what each role should be allowed to do, and which actions should be restricted.
* Sensitive information: personal user data, payment/order information, credentials, internal URLs and server-side secrets.
* Business-critical features: payment processing, shipping, paywalls and functionality whose compromise would have major business impact.
* Technology stack: language, framework, libraries, add-ons, database, package manager and third-party services.
* Framework protections: what the framework automatically handles, what it does not handle, and where the application must implement controls itself.

### **3.4 Minimum programming knowledge**

Extensive professional development experience is not a prerequisite. However, a reviewer should understand at least one programming language well enough to build a mental model of what the code is doing.

* Variables and data types: where values are stored and how they are changed.
* Functions and methods: what they accept, what they return and how they are called.
* Objects / classes / modules: how code is organised and how data moves between components.
* Control flow: conditions, loops, exceptions and early returns.
* Basic syntax and framework conventions for the language being reviewed.

_The presenter’s advice: learn one language first. The concepts transfer to other languages, although syntax, libraries and vulnerability patterns must still be adapted._

## **4. Finding source code when you are an external tester**

For a penetration tester or bug bounty hunter who does not already have source-code access, the session recommends starting with what is intentionally delivered to the client before pursuing more involved options. Only use these approaches within the scope and permissions of the engagement.

### **4.1 Inspect client-side assets first**

Client-side code is the HTML, JavaScript and other assets delivered to the browser. A user can inspect these files, so they are a natural first place to look.

* Review JavaScript bundles, source maps where exposed, HTML and static configuration.
* Look for hard-coded API keys, tokens, credentials, internal endpoints, private URLs and environment details.
* Understand API routes, request parameters, client-side workflows and hidden functionality.
* Check whether security decisions are being made only in the browser, such as client-side role checks or token checks.
* Inspect developer comments, console output and debug information.

### **4.2 Inspect installed desktop or mobile applications**

The presenter notes that desktop and mobile packages are distributed to users, so their client-side implementation can often be inspected or reverse engineered. Decompilation may expose application logic and help identify security issues.

* For mobile apps, inspect the package, resources, configuration, embedded assets and compiled/decompiled code.
* Look for hard-coded credentials and tokens, insecure session handling, API endpoints and client-side trust assumptions.
* Remember that mobile applications can have both familiar web/API weaknesses and additional mobile-specific attack surface.

### **4.3 Source-code exposure through other weaknesses**

The session mentions file-read-related weaknesses as possible routes to source-code disclosure, including path traversal and SSRF in environments where those bugs can access local or internal files. The exact result depends on the application architecture and permissions.

| **TECHNICAL CLARIFICATION**XSS does not normally provide arbitrary server-side file read by itself. It may expose data available to the browser or abuse a privileged user’s session. Server-side source disclosure requires a separate capability or weakness that can access server files. |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

### **4.4 Open-source intelligence (OSINT)**

* Review the organisation’s public GitHub repositories and related code-hosting presence.
* Search public paste sites such as Pastebin for accidentally exposed code or configuration.
* Use the Wayback Machine to inspect historical versions of public pages and assets that may contain information no longer visible in the current release.

_The priority order is practical: browser assets first, installed client applications next, then authorised investigation of source exposure and public OSINT._

## **5. The core model: sources, sinks and data flow**

### **5.1 Definitions**

| **Term**         | **Meaning**                                                                                | **Examples**                                                                                                |
| ---------------- | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| Source           | An origin where data enters the application or becomes attacker-influenced.                | HTTP query/body parameters, headers, cookies, path values, file uploads.                                    |
| Sink             | A sensitive operation or destination where unsafe data can cause harm.                     | SQL execution, command execution, template/HTML output, file writes, deserialisation, URL fetching.         |
| Data flow        | The path a value follows from its origin through variables, functions and transformations. | Request handler → controller → service → database helper.                                                   |
| Security control | A mechanism that prevents unsafe use or limits access.                                     | Prepared statements, context-aware output encoding, allowlists, authorisation checks, safe parser settings. |

The session describes a source as the code that allows a vulnerability to happen and a sink as where the vulnerability actually happens. In practical code-review language, think of a source as attacker-influenced data entering the program and a sink as the security-sensitive operation that consumes it.

### **5.2 The key question**

| **ASK THIS FOR EVERY SUSPECTED BUG**Can untrusted or unauthorised data flow from this source to this sink without the correct security control being applied at the right place? |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

### **5.3 A simple analysis sequence**

**1.** Identify the source: where does the value originate? Is it supplied or influenced by a user, another service, a file or a message queue?

**2.** Track the value: follow assignments, function arguments, return values, object properties and transformations.

**3.** Identify the sink: where is the value used in a security-sensitive operation?

**4.** Inspect controls: determine whether validation, sanitisation, encoding, parameterisation or authorisation is applied.

**5.** Check the context: does the protection match the sink? For example, HTML output encoding is not a substitute for SQL parameterisation.

**6.** Verify reachability and impact: can an attacker control the value and reach the sink in the deployed configuration?

### **5.4 Do not confuse similar controls**

| **Control**      | **What it does**                                                                  | **What it does not automatically solve**                               |
| ---------------- | --------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Validation       | Checks that input conforms to expected rules, types, ranges or allowlists.        | Does not replace context-specific encoding or safe query APIs.         |
| Sanitisation     | Transforms or removes unsafe content for a defined use case.                      | A generic “clean input” function is not safe for every output context. |
| Output encoding  | Makes data safe for a specific output context, such as HTML text or an attribute. | Does not prevent SQL injection or authorisation failures.              |
| Parameterisation | Separates SQL query structure from values.                                        | Does not prove the user is authorised to access the selected record.   |
| Authorisation    | Checks whether this user may perform this action on this specific object.         | Authentication alone does not provide object-level access control.     |

## **6. Fast triage: high-value searches**

The presenter’s quick-audit strategy is to search for patterns that are strongly associated with serious vulnerabilities. This is not a substitute for deeper review; it is a way to quickly find high-value places to investigate.

### **6.1 Search for dangerous functions**

Start with functions that perform sensitive operations, then inspect whether untrusted input can reach them. The specific function names depend on the language and framework.

| **Bug class**              | **Search direction / likely sink family**                    | **What to verify**                                                                                                           |
| -------------------------- | ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| Command or code injection  | Code-evaluation functions; process or shell execution APIs.  | Is the argument attacker-controlled? Is it interpreted as code or a command? Are arguments safely separated and constrained? |
| SQL injection              | Query construction and database execution functions.         | Is user data concatenated into query text, or passed as a bound parameter?                                                   |
| XSS                        | HTML/template/DOM output operations.                         | Is untrusted data rendered without context-appropriate encoding or safe DOM APIs?                                            |
| XXE                        | XML parser creation and parser configuration.                | Are external entity and unsafe document-type features disabled where appropriate?                                            |
| File write / upload issues | File creation, path joining, extraction and upload handlers. | Can the user control file names, paths, content, type or destination?                                                        |

In the presentation, Vicky demonstrates a global search for \`eval(\` in a Java application. One match leads to a line that reads a request parameter named \`module\` and passes it directly into an evaluation function. The important review step is not simply seeing the word \`eval\`; it is establishing that the request parameter is attacker-controlled and reaches the evaluator without an adequate control.

### **6.2 Search for hard-coded secrets**

Search variable names and strings that commonly indicate secrets:

* password, passwd, pwd, secret, key, private\_key, access\_token, refresh\_token, api\_key, client\_secret, authorization, database credentials.
* Look for credentials in configuration files, JavaScript, tests, examples, comments, build files and repository history.
* Search for known key formats with regex, because developers may use variable names that do not contain “key” or “token”.

### **6.3 Example regex from the session**

AKIA\[0-9A-Z]{16}

This is a pattern for a commonly recognised AWS access-key ID format: the literal prefix \`AKIA\` followed by 16 uppercase alphanumeric characters. In the editor, enable regex mode before searching. Treat a match as a lead to investigate, not proof that a credential is valid or active.

Other possible regex searches include email-like strings, phone numbers and token formats. A simple email pattern can be used to locate likely addresses, but regex results need review because patterns can match false positives or miss unusual valid values.

### **6.4 Search for weak cryptography and hashing**

* Search for MD5, SHA1 and DES references in sensitive security workflows.
* Identify the purpose: password storage, signing, encryption, integrity checks, cache keys or non-security checksums.
* Check whether the algorithm is being used on sensitive user information and whether the use is appropriate for that purpose.

_The session calls these out as important indicators that can be difficult to notice in a black-box test. A string match is not automatically a vulnerability: verify the algorithm, use case, configuration and threat model._

### **6.5 Review third-party dependencies**

* Inspect manifest and lock files, such as \`package.json\` and the associated lockfile in a JavaScript project.
* Inventory direct and transitive dependencies, versions and package sources.
* Check whether versions are outdated or have known CVEs.
* Assess whether the vulnerable component is actually present and reachable in the application’s configuration.
* Use SCA tooling and dependency-update automation, such as Dependabot (mentioned in the session), to maintain visibility over time.

### **6.6 Read developer comments and debug output**

* Search for TODO, FIXME, DEBUG, TEMP, “remove before production”, credentials, internal IPs, private URLs and ticket references.
* Inspect comments in both server-side and client-side code.
* Check console logging and debug statements that may expose internal state or sensitive data.
* Review whether comments or debug data are included in the deployed build, bundle or publicly exposed repository.

| **QUICK TRIAGE ORDER**1) Dangerous functions and data flows 2) Exposed secrets 3) Weak cryptography 4) Vulnerable dependencies 5) Developer comments and debug output. Re-order based on the application’s business context and known architecture. |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

## **7. Deep review: prioritising functions and tracing inputs**

### **7.1 Do not read the whole codebase line by line**

The presenter explicitly warns against trying to review every file and every line of a large application. A codebase can contain tens or hundreds of thousands of lines; reading everything sequentially is usually inefficient. Instead, divide the work and focus on the functions that matter most.

### **7.2 Prioritise high-impact functionality**

* Authentication: login, logout, password reset, MFA, session creation and session renewal.
* Authorisation: role checks, permission checks, object ownership and administrative actions.
* Sensitive data: personal information, payment details, order records, credentials and internal data.
* Business-critical workflows: payments, shipping, account changes, subscriptions and paywalls.
* Database and external integrations: query builders, file stores, payment gateways, webhooks and service-to-service calls.

### **7.3 Follow all user-controlled inputs**

The session calls out HTTP request parameters, HTTP headers and file uploads as important entry points. Expand the review to the actual application’s interfaces, including cookies, path variables, request bodies, query strings and any other externally supplied data source.

### **7.4 Trace each input to its destinations**

**1.** Find where the input is read (controller, route, servlet, request handler or upload endpoint).

**2.** Record the variable name and its origin. Note whether the value is authenticated, user-controlled, indirectly controlled or trusted.

**3.** Use “find references” or global search to trace where the variable is passed, copied, transformed or stored.

**4.** Follow function calls across layers. Do not stop at the first helper method; inspect what the helper actually does.

**5.** Check if the data reaches a sensitive sink: database, command, template, filesystem, parser, redirect, URL fetch or log.

**6.** Inspect the security control at the correct point in the flow and check whether it is complete and enforced server-side.

**7.** Write down reachability, assumptions, evidence and any unanswered questions.

### **7.5 Build a small review map**

| **Review item**      | **Example notes to record**                                                           |
| -------------------- | ------------------------------------------------------------------------------------- |
| Functionality        | Order-status lookup                                                                   |
| Entry point / source | HTTP request parameter \`orderId\`                                                    |
| Identity / role      | Authenticated user; role and ownership requirements to verify                         |
| Sensitive data       | Order, address, email and payment-related information                                 |
| Data flow            | Request handler → query construction → DB execution → response/log                    |
| Sink(s)              | SQL execution; log output; API response                                               |
| Controls expected    | Bound SQL parameter; object-level authorisation; log redaction; response minimisation |
| Validation status    | Code evidence, runtime test, configuration and remaining uncertainty                  |

## **8. Worked examples from the session**

### **8.1 Example A — evaluation of a user-supplied value**

The presenter searches the Java codebase for \`eval(\` and finds one occurrence in a servlet file. The code retrieves a request URI parameter named \`module\` and passes it into an evaluation function without sanitisation or validation. This is the classic source-to-sink reasoning pattern.

| **Review question** | **What the reviewer should establish**                                                                                              |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Source?             | The \`module\` value comes from the HTTP request and is therefore user-controlled unless proven otherwise.                          |
| Sink?               | The value reaches a function that evaluates an input string as code.                                                                |
| Control?            | The example shown does not apply an adequate restriction or validation before evaluation.                                           |
| Impact?             | Depending on the evaluator, language, permissions and runtime, attacker-controlled code may execute within the application process. |
| Next step?          | Trace the route, understand the evaluator, inspect runtime context and validate only in an authorised test environment.             |

| **TECHNICAL PRECISION**\`eval\` is not universally an operating-system command-execution function. It evaluates code or expressions in the relevant language/runtime. Command injection more specifically involves unsafe data reaching shell/process execution. Both are dangerous source-to-sink patterns, but they are not identical vulnerability classes. |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

### **8.2 Example B — SQL injection in order lookup**

The order-status functionality accepts an \`orderId\`, queries the database for the matching order and returns the result. The code shown takes the request parameter and concatenates it into a SQL query. That creates a SQL injection risk because the user’s value becomes part of the query structure.

String orderId = request.getParameter("orderId");\
String sql = "SELECT \* FROM orders WHERE order\_id = '" + orderId + "'";\
Statement stmt = connection.createStatement();\
ResultSet rs = stmt.executeQuery(sql);

Safer pattern: use a prepared statement and bind the value separately. The query structure remains fixed while the parameter is treated as data.

String sql = "SELECT \* FROM orders WHERE order\_id = ?";\
PreparedStatement stmt = connection.prepareStatement(sql);\
stmt.setString(1, orderId);\
ResultSet rs = stmt.executeQuery();

_Important: parameterisation addresses SQL injection; it does not prove the requester is entitled to view the order. Object-level authorisation must be checked separately._

### **8.3 Example C — sensitive order data written to logs**

The order object contains customer information such as email address, credit-card-related data, postal code and street address. The shown code writes the object to a log file. Anyone who can access those logs may then gain access to the customer’s private information.

* Data minimisation: do not log the complete object when only an order ID or status is required.
* Redaction: mask or remove personal and payment-related fields before logging.
* Access controls: restrict log access to authorised operational personnel and systems.
* Retention: avoid keeping sensitive logs longer than necessary.
* Review other sinks: logs, traces, analytics, exception messages and debug consoles can all expose data.

### **8.4 Example D — client-side security logic and secrets**

The presenter describes finding sensitive information in JavaScript and client-side assets, including credentials, private URLs and security checks that should have been enforced by the server. A client-side check can often be changed or bypassed by the user, so it cannot be the sole enforcement point for access control.

* A client-side role check may hide a button but must not be the only control preventing the underlying API action.
* A client-side CSRF-token check or workflow can be modified; the server must validate the relevant token and request context.
* A hard-coded secret exposed in a browser bundle should be treated as disclosed; assess its permissions, rotate it if necessary and move server-only secrets out of client code.

### **8.5 Other vulnerability families named in the session**

| **Issue**                   | **Where to focus during review**                                                                                                             |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Stored XSS                  | Trace input from a request or stored record to every rendering path; check context-specific output encoding.                                 |
| XXE                         | Find XML parser creation/configuration and determine whether external entity resolution is permitted.                                        |
| IDOR / privilege escalation | Find object identifiers and verify server-side permission checks for the specific object and action.                                         |
| SSRF                        | Trace user-controlled URLs/hosts/IPs into server-side fetch operations; examine destination restrictions.                                    |
| Open redirect               | Trace redirect destinations from user input; validate against safe allowlists or trusted destinations.                                       |
| File upload / shell upload  | Inspect content handling, storage path, filename, file type, parser behaviour and whether uploaded files can be executed or served unsafely. |

## **9. Client-side, server-side and mobile review differences**

### **9.1 Client-side code**

The client-side code is already delivered to the user. The presenter’s preferred initial review target is JavaScript because it can reveal information and expose implementation assumptions without needing to obtain server source code.

* Sensitive information leaks: API credentials, tokens, private URLs, internal hostnames and configuration values.
* Hard-coded values and secrets embedded in bundles or source files.
* Developer comments, debug logs, console output and forgotten development notes.
* Client-side-only security decisions or checks that should also be enforced on the server.
* API behaviour: routes, request/response structures, hidden features and expected parameters.

### **9.2 Server-side code**

For server-side logic, focus more heavily on whether security checks are correct, complete and enforced in the right place.

* Authentication and session checks: is the user properly identified and is the session handled safely?
* Authorisation: does the server check permissions for every sensitive action and object?
* Input-to-sink paths: SQL, command execution, file operations, templates, parsers, redirects and URL fetches.
* Sensitive data handling: database reads, API responses, logs, exceptions, caches and backups.
* Framework defaults: confirm which protections are automatically enabled and whether the application has disabled or bypassed them.

### **9.3 Mobile application code**

The presenter notes that mobile apps share many web-application vulnerabilities and also have mobile-specific issues. Audit both sets instead of treating mobile as a completely separate discipline.

* Insecure session management.
* Hard-coded credentials, API keys and tokens.
* Client-side trust decisions and access-control assumptions.
* Embedded endpoints, configuration and sensitive data storage.
* The web/API backend that the mobile application communicates with.

| **PRACTICAL RULE**Client code can reveal secrets and application logic. Server code reveals whether the controls are actually enforced. Mobile code adds package, storage and session concerns, but the API backend still needs its own review. |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

## **10. Automation and tool selection**

### **10.1 Match the tool to the job**

| **Tool category** | **Examples mentioned**                                                                     | **Use**                                                                 |
| ----------------- | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------- |
| SAST              | OWASP-related scanners; ShiftLeft was discussed as an example of data-flow-aware analysis. | Find suspicious custom-code patterns and trace source-to-sink flows.    |
| SCA               | Dependency scanners; Dependabot was mentioned for ongoing dependency updates/monitoring.   | Find vulnerable third-party components and outdated versions.           |
| Secret scanning   | TruffleHog, GitLeaks.                                                                      | Identify hard-coded credentials and secret-like strings.                |
| Manual search     | Sublime Text global search and regex; grep-style searches.                                 | Quickly locate patterns and then manually inspect the surrounding code. |

### **10.2 Prefer data-flow-aware SAST over pattern matching alone**

A simple scanner may grep for strings or known dangerous functions. That can be useful, but it may not understand whether untrusted data actually reaches the dangerous operation. The presenter recommends looking for SAST capabilities that identify sources, identify sensitive sinks and efficiently track data flow between them.

* A keyword match is a clue, not a completed finding.
* Data-flow analysis helps connect an input point to a sensitive operation through multiple layers of code.
* Human review is still needed to understand business logic, framework protections, reachability, authorisation and real-world impact.

### **10.3 CodeQL and Semgrep discussion**

An audience member asks about CodeQL and Semgrep. The presenter says she had not used Semgrep in particular and does not provide a detailed comparison. Her broader point is that a useful SAST tool should do more than search for vulnerable strings; it should reason about sources, sinks and data flow. Do not interpret the session as an endorsement or benchmark of either tool.

### **10.4 Where dynamic testing fits**

Once code review identifies a likely issue, use a controlled test environment to check whether it is reachable and exploitable. Dynamic testing helps confirm framework behaviour, runtime configuration, user permissions and practical impact. Do not infer exploitability from a single suspicious line without considering the full execution path.

## **11. Staying focused and avoiding rabbit holes**

The session addresses the tendency to spend hours or days investigating one suspicious area while losing sight of the original objective. There may always be another bug to find, so prioritisation is essential.

### **11.1 Start with an explicit plan**

* List the vulnerability classes you intend to check.
* List the critical functions where those vulnerabilities would have the greatest impact.
* Define what counts as a completed review item: code path traced, control inspected, finding recorded and verification performed where possible.

### **11.2 Use impact to choose the next task**

| **Priority signal**                              | **Why it should move up the queue**                                                          |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| Authentication / authorisation code              | A flaw may affect many users or expose privileged functionality.                             |
| Sensitive personal or payment data               | A flaw may cause privacy, financial or regulatory impact.                                    |
| Remote input reaching dangerous sinks            | May permit injection, data access, file manipulation or server-side requests.                |
| Business-critical operations                     | Payments, shipping, account changes and subscription logic can directly affect the business. |
| Known vulnerable dependencies or exposed secrets | May provide a direct and well-understood attack path if reachable and active.                |

### **11.3 Practical anti-rabbit-hole rules**

* Timebox initial investigation. Record what is known and what remains uncertain.
* Keep a parking-lot list for interesting but lower-priority observations.
* Do not spend hours proving a low-impact issue while critical authentication or data-handling paths remain unchecked.
* When blocked, inspect callers, framework documentation, tests, configuration or runtime behaviour instead of repeatedly reading the same code.
* Use automated results as leads so that manual effort is spent verifying suspicious locations rather than performing a blind sweep.

| **REVIEW MINDSET**The goal is not to find every possible bug in one sitting. The goal is to systematically identify and validate the highest-risk weaknesses within the available scope and time. |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |

## **12. End-to-end manual code review checklist**

Use this as the master checklist for a review. Mark each item only when you have checked it, not merely because a tool was run.

### **A. Scope and setup**

* ☐ Confirm written authorisation, scope, repositories, branches and environments.
* ☐ Identify application type: web, API, mobile, desktop, service or hybrid.
* ☐ Identify languages, frameworks, runtime versions, databases and package managers.
* ☐ Obtain the source repository, build instructions, configuration and relevant documentation.
* ☐ Set up an IDE with global search, regex search, symbol/reference navigation and multiple-file viewing.
* ☐ Prepare terminal/scripts and the appropriate SAST, SCA and secret-scanning reports.
* ☐ Understand how to run the application or its tests in a safe local/staging environment.

### **B. Understand the application**

* ☐ Map major components, routes, services, data stores and external integrations.
* ☐ Identify authentication and session-management flows.
* ☐ Identify authorisation logic, roles, groups and permission levels.
* ☐ List sensitive data handled by the application.
* ☐ List business-critical workflows such as payments, orders, shipping and subscriptions.
* ☐ Identify third-party frameworks, libraries, SDKs and add-ons.
* ☐ Understand framework defaults and security controls that may affect the review.

### **C. Fast triage searches**

* ☐ Search for dangerous evaluation, command/process execution and query-construction functions.
* ☐ Search for SQL query strings, concatenation and raw database execution.
* ☐ Search for HTML/template/DOM output operations and unsafe rendering patterns.
* ☐ Search for XML parser creation and configuration.
* ☐ Search for file upload, file write, archive extraction and path-building logic.
* ☐ Search for passwords, API keys, access tokens, private keys, database credentials and secret-like formats.
* ☐ Search for MD5, SHA1 and DES; confirm context and purpose for every relevant result.
* ☐ Review dependency manifests and lockfiles for vulnerable/outdated versions and known CVEs.
* ☐ Run secret scanning and inspect likely matches manually.
* ☐ Search comments, TODO/FIXME, debug statements, console logs, internal IPs, private URLs and ticket references.

### **D. Deep functionality review**

* ☐ Prioritise authentication, authorisation, sensitive-data and business-critical code paths.
* ☐ Identify all external input sources relevant to the feature.
* ☐ Trace each important input through variables, functions, services and transformations.
* ☐ Identify sensitive sinks reached by the input.
* ☐ Inspect validation, sanitisation, encoding, parameterisation and permission checks.
* ☐ Confirm security checks are enforced server-side and cannot be bypassed by changing client code.
* ☐ Check whether object identifiers are bound to the authenticated user and permitted action.
* ☐ Inspect how sensitive values are stored, returned, logged, cached and transmitted.
* ☐ Check error handling and exception messages for data leakage.
* ☐ Inspect framework configuration and any custom overrides.

### **E. Verify and report**

* ☐ Confirm the source is controllable and the sink is reachable.
* ☐ Check whether the vulnerability is mitigated by framework behaviour or upstream validation.
* ☐ Reproduce the issue in an authorised test environment where possible.
* ☐ Assess impact, affected roles/data, prerequisites and realistic reachability.
* ☐ Remove false positives and document assumptions or uncertainty.
* ☐ Record file, function, line, data flow, evidence, impact and remediation.
* ☐ Retest after remediation and add regression coverage where appropriate.

## **13. Vulnerability-specific review checklist**

### **13.1 Injection and unsafe interpretation**

* ☐ Can user-controlled input reach a code-evaluation or expression-evaluation function?
* ☐ Can untrusted input reach a shell/process execution API?
* ☐ Are command arguments separated safely rather than assembled into a shell string?
* ☐ Can request data be concatenated into SQL query text?
* ☐ Are database values passed through parameterised query APIs?
* ☐ Can input reach template, HTML or DOM output without context-aware handling?
* ☐ Are XML parsers configured to prevent unsafe external entity processing?

### **13.2 Authentication, authorisation and object access**

* ☐ Does the server authenticate the caller before sensitive actions?
* ☐ Does the server authorise the exact action and target object for the current user?
* ☐ Can a caller change an ID, account number, order ID or resource reference to access another user’s data?
* ☐ Are role checks performed server-side on every relevant route and service path?
* ☐ Are session creation, renewal, invalidation and expiry handled safely?
* ☐ Are sensitive endpoints protected even when the UI hides the relevant control?

### **13.3 Sensitive data, secrets and logging**

* ☐ Are credentials or tokens hard-coded in source, client bundles, comments, tests or repository history?
* ☐ Do secrets have more privilege than required, and can they be rotated/revoked?
* ☐ Are personal or payment-related fields included in logs, traces or exception messages?
* ☐ Are logs access-controlled, redacted and retained only as needed?
* ☐ Does the client receive more data than it needs?
* ☐ Are private URLs, internal IPs or environment details exposed unintentionally?

### **13.4 Dependencies and cryptography**

* ☐ Are direct and transitive dependencies inventoried?
* ☐ Are any dependency versions affected by known CVEs?
* ☐ Is the vulnerable dependency actually used in the deployed application path?
* ☐ Are MD5, SHA1 or DES used in a security-sensitive context?
* ☐ Is a password hash being confused with a general-purpose hash?
* ☐ Are cryptographic keys and secrets stored and managed outside public source code?

### **13.5 SSRF, redirects and file handling**

* ☐ Can user input control a server-side URL fetch, hostname or IP address?
* ☐ Are outbound destinations restricted to an explicit allowlist where possible?
* ☐ Are redirect targets validated rather than blindly accepted from the request?
* ☐ Can file names or paths influence where uploaded or extracted files are written?
* ☐ Are uploads validated and stored safely, outside executable paths where appropriate?
* ☐ Can uploaded content be interpreted, executed or served with unsafe content handling?

## **14. Review worksheet and finding template**

### **14.1 Source-to-sink tracing worksheet**

| **Field**                        | **Record during review**                                                                                         |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Feature / workflow               | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| File / function                  | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Input source                     | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Who controls the input?          | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Data flow / call chain           | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Sensitive sink                   | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Expected security control        | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Control observed in code         | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Can the source reach the sink?   | Yes / No / Unclear — evidence: \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_                            |
| Runtime verification             | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Impact / affected data or action | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |
| Open questions / assumptions     | \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ |

### **14.2 Finding write-up template**

**Title:** \[Vulnerability class] in \[feature/component] allows \[impact].

**Summary:** Explain the insecure behaviour in plain language and state the root cause.

**Location:** Repository, file, function/method and relevant line(s).

**Source:** Identify the attacker-controlled or unauthorised input.

**Sink:** Identify the sensitive operation that consumes the input.

**Missing/ineffective control:** Explain what validation, encoding, parameterisation or authorisation check is missing or incorrect.

**Impact:** Describe affected data, users, functions and business consequences.

**Evidence:** Include the relevant code path and safe reproduction evidence.

**Remediation:** Recommend the correct control at the correct layer and any follow-up actions.

**Verification:** Explain how the fix was or should be retested.

### **14.3 Questions to ask before marking a finding confirmed**

* ☐ Is the input truly attacker-controlled or otherwise untrusted?
* ☐ Does the data actually reach the suspected sink in a reachable execution path?
* ☐ Is there a framework or upstream control that changes the risk?
* ☐ Is the relevant check performed on the server, not only in the client?
* ☐ Does the protection match the specific sink and context?
* ☐ Can the issue be reproduced or otherwise strongly demonstrated?
* ☐ Is the impact accurately described without exaggeration?

## **15. Beginner learning path and practice exercises**

The presenter recommends learning the basics, studying reliable code-review guidance, and then practising on intentionally vulnerable applications with answer keys so that you can confirm whether your analysis is correct.

### **Stage 1 — Learn to read code**

* ☐ Choose one language and learn variables, functions, objects/classes, control flow and basic syntax.
* ☐ Read a small web application and trace one HTTP request from route/controller to service and database.
* ☐ Learn the framework’s routing, authentication, templating and database conventions.
* ☐ Practise navigating callers, definitions and cross-references in your IDE.

### **Stage 2 — Build pattern recognition**

* ☐ Create a personal list of sources and sinks for the language and framework you are studying.
* ☐ Practise searches for query execution, command execution, evaluation, template rendering and file operations.
* ☐ Practise regex searches for secret formats and common sensitive strings.
* ☐ Review dependency manifests, comments and logs.

### **Stage 3 — Review vulnerable applications**

* ☐ Use an intentionally vulnerable application in a local or otherwise authorised lab.
* ☐ Practise finding the source and sink for each vulnerability before reading the answer key.
* ☐ Compare your reasoning with the provided explanation and record missed patterns.
* ☐ Repeat with a different language or framework to build transferable skills.

### **Stage 4 — Combine tools and manual validation**

* ☐ Run SAST, SCA and secret-scanning tools against a lab repository.
* ☐ Choose a sample of results and verify them manually.
* ☐ Identify false positives and try to understand why they occurred.
* ☐ Look for a real issue that the scanner did not report and document the reasoning.

### **Stage 5 — Build your own cheat sheet**

Start with established guidance, then maintain your own language- and framework-specific searches. Keep patterns that have been useful, remove noisy patterns, add new ones discovered through review and note the conditions under which each pattern is actually dangerous.

## **Appendix A. Audience Q\&A and additional takeaways**

### **A.1 Do I need extensive coding experience?**

No. The presenter says extensive programming experience is not necessary, but a working understanding of at least one language is important. You should be able to understand variables, functions and the program’s basic logic.

### **A.2 Do I need to read every line?**

No. For large applications, review critical functions line by line and use global search, SAST, SCA and secret scanners to narrow the search. Prioritise authentication, authorisation, sensitive data and business-critical features.

### **A.3 What about frameworks?**

Understand the framework’s built-in protections before concluding that a pattern is vulnerable. Frameworks may provide CSRF, XSS or XML-related protections, but the application can misconfigure, disable or bypass them. Runtime testing can help resolve uncertainty.

### **A.4 How should I review minified or obfuscated client-side code?**

The presenter suggests using a deobfuscator as a first step where necessary, then manually searching for patterns. She personally preferred manual string/regex/grep-style review for client-side audits. TruffleHog and GitLeaks were mentioned for secret scanning.

### **A.5 Which tools are recommended?**

The session names OWASP-related scanning tools generally, SAST, SCA and DAST categories, TruffleHog and GitLeaks for secrets, Dependabot for dependency monitoring, and ShiftLeft as an example of data-flow-oriented SAST. The presenter did not provide a detailed comparative review of CodeQL or Semgrep and said she had not used Semgrep specifically.

### **A.6 What if I encounter a language I do not know?**

Start with the official language documentation. Learn how variables, objects, functions and syntax work. The presenter says that this foundational knowledge is often enough to transfer concepts from a language you already know, while allowing you to interpret the new code’s flow.

### **A.7 How are mobile code reviews different?**

Mobile apps contain familiar web vulnerabilities and mobile-specific risks. The presenter specifically calls out insecure session management and hard-coded credentials/tokens as high-value areas to review.

### **A.8 What about machine learning for code analysis?**

The presenter had not personally worked extensively in this area, but described machine learning that identifies new vulnerable patterns or new vulnerability classes as a potentially exciting direction. This was an idea discussed, not a demonstrated technique.

### **A.9 How do I avoid frustration?**

Security reviews can be frustrating because there may always be more bugs to find. Use automation to identify suspicious locations and spend your manual effort verifying them, rather than blindly sweeping a huge repository.

### **A.10 What advice was given about writing a technical book?**

This was a side question, not a code-review method. The presenter recommended mapping the book’s structure first, deciding which vulnerabilities and details to cover, then writing steadily without rushing. Structure, pacing and a sustainable process were emphasised.

## **Appendix B. Tools, references and session context**

### **B.1 Named tools and resources**

| **Name**                                 | **How it appeared in the session**                                                                                                                          |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sublime Text                             | Presenter’s preferred editor; used to demonstrate global and regex search.                                                                                  |
| TruffleHog                               | Mentioned as a tool for finding hard-coded secrets.                                                                                                         |
| GitLeaks                                 | Mentioned as another secret-scanning tool.                                                                                                                  |
| Dependabot                               | Mentioned in the context of tracking/updating third-party dependencies.                                                                                     |
| SAST / SCA / DAST                        | Automated approaches for custom-code analysis, dependency analysis and dynamic application testing.                                                         |
| OWASP Manual Code Review Guide           | Recommended as a major resource for learning vulnerability-specific source-code review; described during the session as an approximately 200-page document. |
| OWASP Code Review Guide / regex patterns | Mentioned by an audience member as a source of useful search patterns.                                                                                      |
| TarPit Java                              | The intentionally vulnerable Java application used for the demonstration; described as containing OWASP Top 10 issues, business-logic flaws and data leaks. |
| BugBountyHunter.com                      | Session sponsor; described as a practice platform with realistic vulnerable websites, report submission, triage and feedback.                               |

### **B.2 Practice and learning guidance**

* Read the OWASP Manual Code Review Guide and use the vulnerability-specific material as a starting reference.
* Practise on intentionally vulnerable applications and compare findings against answer keys.
* Build personal cheat sheets over time; tailor search patterns to the languages and frameworks you actually review.
* Do not rely on a scanner that only searches for strings. Prefer analysis that models data flow from sources to sinks.

### **B.3 Session activities and announcements**

* The session ended with a quiz: a Java file containing multiple serious vulnerabilities for participants to identify using the techniques discussed.
* The sponsor platform was promoted as a place to practise bug bounty workflows and receive triage feedback on submitted reports.
* The closing announcements referenced a future LangSec session, an introductory Hack The Box workshop, and an OWASP Developer Security Summit / call for papers. These were event announcements from the recording and should not be treated as current schedules.

## **Appendix C. Technical clarifications to avoid common misunderstandings**

These clarifications preserve the teaching intent while tightening a few technical points that can be easy to overgeneralise when taking notes from a spoken presentation.

### **C.1 \`eval\` versus command injection**

An \`eval\`-style function generally evaluates source code or an expression in a language runtime. It may lead to arbitrary code execution, but it is not automatically shell command injection. Command injection specifically concerns unsafe input reaching a command interpreter or process-execution interface. Identify the actual sink before naming the bug class.

### **C.2 A regex match is not proof of an active secret**

A string matching a known key format may be fake, expired, revoked, test-only or otherwise unusable. Confirm context and ownership through authorised processes. Do not attempt to use a discovered secret against systems outside scope. Treat exposed credentials as potentially compromised and recommend rotation where appropriate.

### **C.3 Weak-algorithm keywords need context**

Finding MD5, SHA1 or DES is a reason to investigate, not enough on its own to establish impact. Identify where and why it is used. A legacy checksum use case is different from using a weak primitive to protect passwords, signatures or sensitive data.

### **C.4 Client-side code is visible by design**

The browser must receive client-side code to execute it. The security issue is not that JavaScript can be viewed; it is that developers may accidentally place secrets or sensitive implementation details there, or rely on client-side checks as the only security control.

### **C.5 Validation, encoding and authorisation are different**

Do not use the vague phrase “sanitize input” as a universal fix. Use the right protection for the operation: parameterised queries for SQL, context-aware output encoding for XSS, safe APIs/allowlists for command and URL handling, safe parser configuration for XML, and server-side authorisation for object access.

### **C.6 Source disclosure paths are architecture-dependent**

A file-read weakness may disclose source code when the application process can access the file and the attacker can retrieve the result. Path traversal and some SSRF/LFI patterns may create that condition. XSS alone normally does not grant server-side filesystem access.

| **FINAL PRINCIPLE**Do not stop at “this function looks dangerous”. Prove the input origin, trace the data flow, understand the sink, inspect the exact control, consider framework/runtime behaviour, and verify impact in an authorised environment. |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
