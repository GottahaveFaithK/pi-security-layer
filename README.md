# Pi Decision Layer

An AI-powered security and authorization layer for the Pi coding agent.

## Overview

Pi Decision Layer intercepts agent tool calls and evaluates them before execution. It combines deterministic security checks with contextual LLM evaluation to distinguish routine actions from potentially destructive, unauthorized, or sensitive operations.

The goal is to reduce unnecessary approval prompts while maintaining user control over higher-risk actions.

## Features

- **Tool interception:** Evaluates read, write, edit, and bash operations before execution.
- **Deterministic protection:** Blocks predefined dangerous operations and access to protected paths.
- **Contextual AI evaluation:** Uses an LLM to assess proposed actions against the user's objectives.
- **Human approval:** Requests permission for actions that exceed configured risk thresholds.
- **Fail-closed behavior:** Defaults to blocking or requesting approval when evaluation cannot be completed.

## Architecture

The extension intercepts supported tool calls, applies deterministic security checks, and constructs contextual information for LLM evaluation. Based on the evaluation results and configured thresholds, actions are either permitted, blocked, or presented to the user for approval.

## Documentation

**[Project Report](./Project%20Report.pdf)**

The accompanying report, written by the developer, covers:

- Problem identification and design rationale
- Application architecture and implementation
- LLM integration and evaluation methodology
- Development challenges and architectural changes
- Testing, results, and known limitations
- Future improvements

## Limitations

This project is a prototype and is not intended to provide comprehensive system-level security. Dynamically created tools and other execution paths outside the intercepted tool set remain known limitations.

## Development

Built as a Pi extension using TypeScript and an LLM-based evaluation service.

AI-assisted development tools were used throughout the project, including a development harness created by the developer.
