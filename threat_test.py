from inference.threat_inference import predict_threat

test_flow = {
    "duration": 10.0,
    "packet_count": 20,
    "byte_count": 20000,
    "protocol": "TCP"
}

result = predict_threat(test_flow)
print("Threat Prediction:", result)
