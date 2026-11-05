# KeenSafe API Security Lab

**Group 4 - API Security Ecosystem**

This repository contains an intentionally vulnerable API ecosystem developed from scratch for the KeenSafe Cyber Range project. 

## Tech Stack
* Backend: FastAPI (Python)
* Database: PostgreSQL
* Containerization: Docker & Docker Compose
* Auth: OAuth 2.0 / JWT

## Vulnerability Scope
* BOLA (Broken Object Level Authorization)
* BFLA (Broken Function Level Authorization)
* Broken Authentication
* Excessive Data Exposure
* Mass Assignment

## How to Run

Start the lab:
```bash
docker compose up --build
