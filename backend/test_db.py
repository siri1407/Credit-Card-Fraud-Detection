from backend.database import get_db_connection

try:
    connection = get_db_connection()
    print("TiDB Connected Successfully!")

    cursor = connection.cursor()
    cursor.execute("SELECT DATABASE()")
    print("Database:", cursor.fetchone())

    cursor.close()
    connection.close()

except Exception as e:
    print("Connection Failed:", e)