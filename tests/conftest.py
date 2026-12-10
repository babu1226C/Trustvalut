import io
import pytest
from cachelib import SimpleCache
from app import create_app, db
from app.models import User


@pytest.fixture()
def app(tmp_path):
    upload_dir = tmp_path / 'private'
    upload_dir.mkdir()
    app = create_app({
        'TESTING': True,
        'WTF_CSRF_ENABLED': False,
        'SECRET_KEY': 'test-secret-key',
        'SQLALCHEMY_DATABASE_URI': 'sqlite://',
        'UPLOAD_FOLDER': str(upload_dir),
        'SESSION_TYPE': 'cachelib',
        'SESSION_CACHELIB': SimpleCache(),
    })
    with app.app_context():
        db.drop_all()
        db.create_all()
        from app import install_audit_guards
        install_audit_guards()
        owner = User(name='Owner User', email='owner@example.test')
        owner.set_password('OwnerPassword123!')
        viewer = User(name='Viewer User', email='viewer@example.test')
        viewer.set_password('ViewerPassword123!')
        stranger = User(name='Stranger User', email='stranger@example.test')
        stranger.set_password('StrangerPassword123!')
        db.session.add_all([owner, viewer, stranger])
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client, email, password):
    return client.post('/login', data={'email': email, 'password': password}, follow_redirects=True)


def upload_file(client, name='secret.txt', content=b'top secret material'):
    return client.post('/documents/upload', data={'file': (io.BytesIO(content), name)}, content_type='multipart/form-data', follow_redirects=True)


@pytest.fixture()
def helpers():
    return {'login': login, 'upload_file': upload_file}
