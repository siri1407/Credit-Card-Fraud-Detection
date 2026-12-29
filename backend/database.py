import mysql.connector
def get_db_connection():
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="Lakshmi@14072006",
        database="credit_card_fraud"
    )
    return connection


# import mysql.connector
# import os

# def get_db_connection():
#     connection = mysql.connector.connect(
#         host=os.environ.get("DB_HOST"),
#         user=os.environ.get("DB_USER"),
#         password=os.environ.get("DB_PASSWORD"),
#         database=os.environ.get("DB_NAME"),
#         port=int(os.environ.get("DB_PORT", 3306)),
#         connection_timeout=10
#     )
#     return connection