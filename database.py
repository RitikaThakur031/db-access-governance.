
import mysql.connector
from mysql.connector import Error
from config import Config


def get_connection():
    try:
        return mysql.connector.connect(
            host=Config.MYSQL_HOST,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DATABASE,
            port=Config.MYSQL_PORT
        )
    except Error as error:
        print("Database connection error:", error)
        return None


def fetch_all(query, params=None):
    connection = get_connection()

    if connection is None:
        return []

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute(query, params or ())
        return cursor.fetchall()

    except Error as error:
        print("Database query error:", error)
        return []

    finally:
        if cursor:
            cursor.close()
        connection.close()


def fetch_one(query, params=None):
    connection = get_connection()

    if connection is None:
        return None

    cursor = None

    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute(query, params or ())
        return cursor.fetchone()

    except Error as error:
        print("Database query error:", error)
        return None

    finally:
        if cursor:
            cursor.close()
        connection.close()


def get_table_count(table_name):
    allowed_tables = {
        "users",
        "governed_databases",
        "access_requests",
        "access_grants",
        "security_risks",
        "audit_logs",
        "departments"
    }

    if table_name not in allowed_tables:
        return 0

    result = fetch_one(
        f"SELECT COUNT(*) AS total FROM `{table_name}`"
    )

    return result["total"] if result else 0
