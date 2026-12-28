# CI-only synthetic public response; not copied into the backend Docker image.
from oscore.api import create_app
from tests.fixture import fake_fetch
app=create_app(fetch=fake_fetch)
