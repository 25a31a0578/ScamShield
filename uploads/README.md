# Uploads (`uploads/`)

Temporary staging folder used during email screenshot analysis.

## How It Works

1. When a user uploads a PNG, JPG, or JPEG screenshot via `POST /api/analyze/email-image`, `backend/utils/validators.py` validates the file extension, size limit, and real image format using Pillow.
2. `backend/services/image_analyzer.py` writes the validated bytes to a randomized UUID filename in this folder while invoking Gemini multimodal vision.
3. Immediately after processing (inside a `finally` block), the temporary file is deleted so uploaded email screenshots are not left stored on disk.

## Git Hygiene

All uploaded image files are excluded via `.gitignore`; only this `README.md` is tracked.

## How to Test

Run `pytest tests/test_image.py -v` and confirm no leftover temporary image files remain inside `uploads/`.
