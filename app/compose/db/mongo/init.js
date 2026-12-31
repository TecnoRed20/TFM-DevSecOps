// Usuario de aplicacion con permisos solo sobre la base `tfm`.
db = db.getSiblingDB('tfm');
db.createUser({ user: 'tfm_app', pwd: process.env.MONGO_APP_PASSWORD, roles: [{ role: 'readWrite', db: 'tfm' }] });
db.createCollection('comments');
db.comments.createIndex({ ticketId: 1, createdAt: -1 });