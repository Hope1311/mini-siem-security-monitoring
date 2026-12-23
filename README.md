\# Mini SIEM – Security Log Analysis and Detection Validation



\*\*Author:\*\* Amal Tlili  

\*\*Academic Year:\*\* 2026–2027



\## Overview



Mini SIEM is a Python-based security monitoring project designed to analyze SSH attack logs, detect suspicious activities, and validate detection rules.



The project combines historical security log analysis with real-time SSH monitoring in a Linux environment. It also includes an AI SOC Assistant to support alert analysis.



\## Key Features



\- Analysis of SSH attack datasets containing over 145,000 security events.

\- Detection of repeated SSH login attempts.

\- Identification of suspicious command execution.

\- Real-time SSH log collection and monitoring.

\- Automated security alert generation.

\- Interactive security dashboard.

\- AI-assisted alert analysis using the Groq API.



\## Detection Rules



\- \*\*SSH-DET-001:\*\* Repeated SSH Login Events.

\- \*\*SSH-DET-002:\*\* Suspicious Command Execution.

\- \*\*LIVE-SSH-001:\*\* Repeated SSH authentication failures in real time.



\## Technologies



Python, Streamlit, Pandas, Plotly, Linux (Ubuntu), SSH, Syslog, VMware, Groq API.



\## Project Structure



\- `app.py` – Main Streamlit dashboard.

\- `mini-siem.py` – Historical log analysis.

\- `live\_receiver.py` – Live Syslog collection.

\- `live\_detector.py` – Real-time SSH detection.

\- `ai\_assistant.py` – AI SOC Assistant.

\- `src/` – Data loading and detection modules.

\- `test\_detection.py` – Detection validation tests.

\- `requirements.txt` – Python dependencies.



\## Installation



1\. Clone the repository.

2\. Create and activate a Python virtual environment.

3\. Install dependencies:



```bash

pip install -r requirements.txt

```



4\. Configure the required data files and environment variables.

5\. Run the dashboard:



```bash

streamlit run app.py

```



\## Security Notice



The original datasets, live security logs, credentials, and environment files are not included in this public repository. Configure your own environment variables and data files before running the project.

## Configuration

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure the AI SOC Assistant (optional)

Create a `.env` file in the project root using `.env.example` as a template, then add your own Groq API key:

```env
GROQ_API_KEY=your_groq_api_key_here
```

Never commit your `.env` file or share your API key.

### 3. Prepare the data

The original datasets and live monitoring logs are not included in this repository. Provide the required data files before running the historical analysis or live monitoring components.

### 4. Run the dashboard

```bash
streamlit run app.py
```

## Limitations

- Historical analysis depends on the availability and correct format of the input dataset.
- Real-time monitoring requires a configured Linux SSH/Syslog environment and a running log receiver.
- AI-assisted alert analysis requires a valid Groq API key and internet access.
- Detection results depend on the implemented rules and available log data. This academic project is not a replacement for an enterprise SIEM.

\## Project Scope



This project is an academic implementation focused on security log analysis, attack detection, real-time monitoring, and detection validation.

