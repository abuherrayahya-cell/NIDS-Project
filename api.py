from collections import deque
import joblib, pandas as pd
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
# CORS: بيسمح للمتصفح يكلّم السيرفر (للتطوير المحلي فقط)
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

model = joblib.load(r"C:\Users\Dell\Downloads\NIDS_Project\outputs\nids_pipeline.pkl")
alerts = deque(maxlen=200)   # آخر 200 نتيجة

@app.post("/api/predict")
def predict(record: dict):
    pred = int(model.predict(pd.DataFrame([record]))[0])
    result = {"label": "ATTACK" if pred else "NORMAL",
              "protocol": record.get("protocol_type"),
              "bytes": record.get("src_bytes")}
    alerts.appendleft(result)
    return result

@app.get("/api/alerts")
def get_alerts():
    return list(alerts)