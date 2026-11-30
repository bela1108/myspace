import pickle

with open("data.pkl", "rb") as handle:
    pickle.Unpickler(handle)
