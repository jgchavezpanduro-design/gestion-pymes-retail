const bcrypt = require('bcryptjs');
const { execSync } = require('child_process');
bcrypt.hash('password', 10).then(hash => {
  execSync(`mysql -u root gestion_negocios -e "UPDATE usuarios SET password_hash='${hash}' WHERE email='admin@gestion.com'"`);
  console.log('Listo');
});
