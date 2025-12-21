from inference.feature_mapper import flow_to_features

sample_flow = {
    "duration": 10.0,
    "packet_count": 20,
    "byte_count": 20000,
    "protocol": "TCP"
}

x = flow_to_features(sample_flow)
print(x)
print(x.shape)