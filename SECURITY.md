# Security

Kervex is a research experiment. Read the warning at the top of the [README](README.md) before running it, and run it only in a disposable environment.

## Reporting a vulnerability

Open a [GitHub Issue](https://github.com/CAPHTECH/kervex/issues). Issues are public: describe the problem and how to reproduce it, and do not include secrets, credentials or personal data.

Pull requests from outside the project are not accepted. Describe a suggested fix in the issue instead.

## Scope

The safety model and its limits are described in the README, under "Research Experiment — Safety Model & Non-Goals". Behaviour that section already states (for example, that admitted machine code runs in the Kervex process with no run-time syscall or memory isolation, or that `/evolve-core` runs AI-written tests unsandboxed) is a known limitation, not a vulnerability. Reports that a check documented there can be bypassed are welcome.
