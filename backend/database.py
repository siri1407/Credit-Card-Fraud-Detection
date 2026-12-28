import mysql.connector
def get_db_connection():
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="Lakshmi@14072006",
        database="credit_card_fraud"
    )
    return connection