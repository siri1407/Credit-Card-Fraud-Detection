from database import get_db_connection
try:
    connection=get_db_connection()
    if connection.is_connected():
        print("my sql connected")
    connection.close()
except Exception as e:
    print("Connection failed",e)
