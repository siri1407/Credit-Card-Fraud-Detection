import os
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "Models")

model = joblib.load(os.path.join(MODEL_DIR, "best_model.pkl"))
scaler = joblib.load(os.path.join(MODEL_DIR, "fraud_scaler.pkl"))

import time
import pandas as pd

start_time = time.time()

df = pd.read_csv("Dataset/creditcard.csv")
print("CSV reading time:", time.time() - start_time)

required_columns = ["Time"] + [f"V{i}" for i in range(1, 29)] + ["Amount"]

X = df[required_columns].fillna(0)

scaled = scaler.transform(X)
print("Scaling time:", time.time() - start_time)

predictions = model.predict(scaled)
print("Prediction time:", time.time() - start_time)

print("Total time:", time.time() - start_time)