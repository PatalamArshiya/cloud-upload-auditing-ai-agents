# M0.4 – LLM Agents and Tool-Use Basics

## 1. Introduction

A Large Language Model (LLM) is an AI model that understands and generates human language. LLMs can analyze information, answer questions, summarize data, and support decision-making.

An AI Agent is a system that uses an AI model to understand a task, plan actions, use tools, and produce results.

## 2. What is an AI Agent?

An AI Agent is a software system that observes its environment, processes information, makes decisions, and performs actions to achieve a specific goal.

**Main components of an AI Agent:**
1. Input – Receives information.
2. Reasoning – Analyzes the given information.
3. Planning – Decides what actions are required.
4. Tool Usage – Executes tasks using available tools.
5. Output – Produces results or reports.

## 3. What is Tool Use?

Tool use means allowing an AI Agent to interact with external tools or software to perform specific tasks.

Examples:
- Calling APIs
- Reading files
- Running security tests
- Querying databases
- Generating reports

## 4. Types of Agents in Our Project

Our project uses different modules to perform security assessment activities.

**1. Security Planner Agent**

- Creates a security test plan.
- Identifies which checks should be performed.
- Organizes the testing workflow.

**2. Security Test Engine**

- Executes predefined security checks.
- Examines upload-related metadata.
- Collects test results and observations.

**3. Security Verification Agent**

- Reviews the test results.
- Identifies cases that need further verification.
- Helps distinguish potential issues from confirmed vulnerabilities.

**4. Report Agent**

- Collects the assessment results.
- Generates a security report.
- Provides observations and recommendations.

## 5. How Agents Work Together

The general workflow is:

User Upload Activity  
↓  
Security Planner Agent  
↓  
Security Test Engine  
↓  
Security Verification Agent  
↓  
Report Agent  
↓  
Security Assessment Report

## 6. Role of AI Agents in Our Project

The main goal is to support security auditing of direct-to-cloud file uploads. Agents help organize security checks, analyze collected evidence, and prepare reports.

Currently, our project uses rule-based logic for planning, testing, verification, and reporting. LLM-based reasoning and advanced autonomous tool usage are possible future enhancements.

## 7. Conclusion

LLM agents and tool use help automate complex tasks by combining reasoning, planning, and external tools. In our project, these concepts provide the foundation for building an intelligent security auditing framework for direct-to-cloud file uploads.
