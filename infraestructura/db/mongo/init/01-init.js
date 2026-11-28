// =========================================================================
// TFM DevSecOps — bootstrap MongoDB
// Crea usuario de aplicación con privilegios mínimos sobre la BD `tfm`.
// =========================================================================
const databaseName = process.env.MONGO_INITDB_DATABASE || 'tfm';
const applicationUser = process.env.MONGO_APP_USERNAME;
const applicationPassword = process.env.MONGO_APP_PASSWORD;
if (!applicationUser || !applicationPassword) {
  throw new Error('MONGO_APP_USERNAME and MONGO_APP_PASSWORD are required');
}
db = db.getSiblingDB(databaseName);

if (!db.getUser(applicationUser)) {
  db.createUser({
    user: applicationUser,
    pwd: applicationPassword,
    roles: [{ role: 'readWrite', db: databaseName }]
  });
}

db.createCollection('comments');
db.comments.createIndex({ ticketId: 1, createdAt: -1 });
db.comments.createIndex({ createdAt: 1 }, { expireAfterSeconds: 0, partialFilterExpression: { ttl: { $exists: true } } });
