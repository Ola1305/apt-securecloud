# APT SecureCloud — Automated Policy Translation for Hybrid Cloud Security

**APT SecureCloud** is a client-side web application that automatically translates high-level security policies into platform-specific enforcement configurations for hybrid cloud environments. It is the prototype implementation of the Automated Policy Translation (APT) framework described in the accompanying thesis.

## Overview

The framework accepts policies written in a custom YAML-based **Policy Specification Language (PSL)** and translates them into:

- **AWS IAM** — JSON policy documents
- **Azure Policy** — Policy definition JSON
- **Linux iptables** — Firewall rule sets in `iptables-restore` format

The translation pipeline comprises five implemented stages: parsing, semantic resolution, conflict detection, platform-specific code generation, and validation.

## Project Structure

```
apt-securecloud/
├── index.html              # Main application page (single-page app)
├── style.css               # Responsive dark-theme UI styles
├── engine.js               # Translation Engine, Platform Abstraction Layer,
│                           #   conflict detection, and validation logic
├── app.js                  # Policy Specification Interface and UI control
└── test-scenarios/
    ├── scenarios.js         # 33 policy translation test scenarios
    ├── conflict-scenarios.js# 9 misconfiguration / conflict detection cases
    ├── runner.js            # Automated test runner
    ├── diagnose.js          # Diagnostic utilities
    └── results.json         # Evaluation results
```

## Running Locally

No build step is required. Open `index.html` in any modern web browser:

```bash
# Option 1: Direct file open
open index.html

# Option 2: Local HTTP server (Python)
python -m http.server 8080
# Then visit http://localhost:8080

# Option 3: Local HTTP server (Node.js)
npx serve .
```

## Running the Test Suite

Open a browser console on the running application and load the test runner:

```javascript
// From the browser console:
import('./test-scenarios/runner.js').then(m => m.runAll());
```

Or run via Node.js:

```bash
node test-scenarios/runner.js
```

## Live Demo

A deployed instance is available at:  
[https://apt-securecloud.najeemabdulwaris234.workers.dev/](https://apt-securecloud.najeemabdulwaris234.workers.dev/)

## Thesis

This prototype accompanies the thesis:

> **Mitigating 'Loss of Cloud Cover': Automated Policy Translation for Hybrid Cloud Security**  
> Abdulwaris Olamilekan Najeem (2022/41154)  
> B.Sc. Cybersecurity, Osun State University, 2026

## Licence

This project was developed as part of an undergraduate research project. All rights reserved by the author.
