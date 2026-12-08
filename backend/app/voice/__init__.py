"""Voice authenticity: is the audio a real person speaking, and does the evidence fit who they claim to be?

- `preprocess`: normalisation, speech segmentation and audio quality evidence.
- `detector`: a pluggable synthetic-speech model (an ONNX file the operator supplies; none by default).
- `risk`: deterministic rules that combine audio evidence with identity and session context into
  ALLOW, STEP_UP or RESTRICT.

Detecting synthetic speech does not prove who is speaking. Nothing in this package verifies identity, and a
low synthetic-speech score never stands in for authentication: a sensitive request from an unverified caller
needs step-up verification whatever the audio looks like.
"""
