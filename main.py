import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, classification_report

col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
]

# 1️⃣ تحميل بيانات التدريب
train_data = pd.read_csv(r"C:\Users\Dell\Downloads\NIDS_Project\KDDTrain+.txt", header=None)
train_data.columns = col_names

enc_protocol = LabelEncoder()
enc_service = LabelEncoder()
enc_flag = LabelEncoder()

train_data["protocol_type"] = enc_protocol.fit_transform(train_data["protocol_type"])
train_data["service"] = enc_service.fit_transform(train_data["service"])
train_data["flag"] = enc_flag.fit_transform(train_data["flag"])
train_data["label"] = train_data["label"].apply(lambda x: 0 if x == "normal" else 1)

X_train = train_data.drop(["label", "difficulty"], axis=1)
y_train = train_data["label"]

# 2️⃣ تحميل بيانات الاختبار
test_data = pd.read_csv(r"C:\Users\Dell\Downloads\NIDS_Project\KDDTest+.txt", header=None)
test_data.columns = col_names
test_data["protocol_type"] = enc_protocol.transform(test_data["protocol_type"])
test_data["service"] = enc_service.transform(test_data["service"])
test_data["flag"] = enc_flag.transform(test_data["flag"])
test_data["label"] = test_data["label"].apply(lambda x: 0 if x == "normal" else 1)

X_test = test_data.drop(["label", "difficulty"], axis=1)
y_test = test_data["label"]

# 3️⃣ تدريب ومقارنة الخوارزميات
models = {
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "KNN": KNeighborsClassifier(n_neighbors=5)
}

for name, model in models.items():
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred) * 100
    print(f"✅ {name}: {acc:.2f}%")
    import matplotlib.pyplot as plt

# رسم المقارنة
names = ["Random Forest", "Decision Tree", "KNN"]
scores = [77.07, 78.87, 77.28]

plt.figure(figsize=(8, 5))
bars = plt.bar(names, scores, color=["#2196F3", "#4CAF50", "#FF9800"])
plt.ylim(70, 85)
plt.title("مقارنة دقة الخوارزميات", fontsize=16)
plt.ylabel("الدقة %")
for bar, score in zip(bars, scores):
    plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.2,
             f"{score}%", ha="center", fontsize=12)
plt.tight_layout()
plt.savefig(r"C:\Users\Dell\Downloads\NIDS_Project\comparison.png")
plt.show()
print("✅ تم حفظ المخطط!")
from sklearn.metrics import ConfusionMatrixDisplay, confusion_matrix

# أفضل نموذج هو Decision Tree
best_model = models["Decision Tree"]
y_pred_best = best_model.predict(X_test)

cm = confusion_matrix(y_test, y_pred_best)
disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["Normal", "Attack"])
disp.plot(cmap="Blues")
plt.title("Confusion Matrix - Decision Tree")
plt.savefig(r"C:\Users\Dell\Downloads\NIDS_Project\confusion_matrix.png")
plt.show()
print("✅ تم حفظ Confusion Matrix!")
import joblib

# حفظ أفضل نموذج
joblib.dump(best_model, r"C:\Users\Dell\Downloads\NIDS_Project\nids_model.pkl")
print("✅ النموذج محفوظ!")