# DB Access Governance

A web-based database access governance system built with Python, Flask, and MySQL. It provides separate user and administrator portals for submitting, reviewing, and tracking database access requests.

## Project Overview

Users can submit a request for access to a database and select the permission and access duration they need. Administrators can review requests and record an approval or rejection. The application also keeps records of users, databases, access grants, security risks, and audit activity.

This project manages governance records. It does **not** execute MySQL `GRANT` or `REVOKE` commands to change privileges on database servers.

## Features

- Separate user and administrator portals
- User sign-in and account management
- Submit database access requests
- Choose a database, permission, and access duration
- Review, approve, or reject requests as an administrator
- Track access grant records
- Manage users and governed databases
- Record and update security risks
- View an audit trail of application activity
- Store project data in MySQL

## Technology Stack

- **Python** — application logic
- **Flask** — web framework
- **MySQL** — database
- **MySQL Connector/Python** — Python-to-MySQL connection
- **HTML** — page structure
- **CSS** — page styling

## Project Structure

```text
.
├── app.py
├── config.py
├── database.py
├── requirements.txt
├── .env.example
├── static/
│   ├── css/
│   └── js/
└── templates/

Requirements
Install these before running the application:
- Python 3
- MySQL Server
- Git
- A web browser
Setup on Windows
1. Clone the repository
Open PowerShell in the folder where you want the project, then run:
git clone https://github.com/RitikaThakur031/db-access-governance..git
cd db-access-governance.
If you already have the project folder, open that folder in VS Code and skip this step.
2. Create and activate a virtual environment
py -m venv .venv
.\.venv\Scripts\Activate.ps1
3. Install the Python packages
python -m pip install -r requirements.txt
4. Configure environment variables
Copy .env.example to a new file named .env:
Copy-Item .env.example .env
Open .env in VS Code and enter your local MySQL settings and a secret key. Use the variable names shown in .env.example. Keep .env private and never commit it to GitHub.
5. Prepare the MySQL database
Start MySQL and create the database and tables using the SQL schema file supplied with the project. Use the database name configured in your .env file.
6. Start the application
python app.py
7. Open the website
While the application is running, open this address in your browser:
http://127.0.0.1:5000
Keep the PowerShell window open while using the website. To stop the application, press Ctrl+C in that window.
Using the Application
1. Sign in through the appropriate portal.
2. A user can submit an access request by selecting a person, database, permission, access type, expiry when required, and business justification.
3. An administrator can review requests and approve or reject them.
4. Review the access grant records to see recorded permissions and their status.
5. Use the security risks section to record and track findings.
6. Use the audit trail to review recorded application events.
The available sign-in accounts depend on the users and password setup in the local MySQL database. Do not publish real passwords in this README or repository.
Security Notes
- Do not upload .env, database passwords, secret keys, or real user credentials.
- Use .env.example only as a template; it should not contain private values.
- This project is intended as a student/demo application. The built-in Flask development server is not intended for production deployment.
- The application records access decisions but does not apply database privileges directly.
Author
Ritika Thakur
License
No license has been added to this repository. Contact the author before reusing or redistributing this project.
