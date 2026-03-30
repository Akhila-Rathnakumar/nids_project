import joblib
import json

features = list(joblib.load(r'c:\Users\ADMIN\Desktop\final project\models\features.pkl'))
with open('model_features.json', 'w') as f:
    json.dump(features, f)
