const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'saas_user',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'gestion_negocios',
  waitForConnections: true,
  connectionLimit: 10
});

const JWT_SECRET = process.env.JWT_SECRET || 'cambia_esto_en_produccion_2026';

function auth(roles = []) {
  return (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Sin token' });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      if (roles.length && !roles.includes(decoded.rol)) {
        return res.status(403).json({ error: 'Sin permiso' });
      }
      req.user = decoded;
      next();
    } catch {
      res.status(401).json({ error: 'Token inválido' });
    }
  };
}

// ── AUTH ──────────────────────────────────────────────────────────────────
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM usuarios WHERE email=? AND activo=1', [email]);
    if (!rows.length) return res.status(401).json({ error: 'Credenciales incorrectas' });
    const user = rows[0];
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Credenciales incorrectas' });
    const token = jwt.sign(
      { id: user.id, nombre: user.nombre, rol: user.rol, negocio_id: user.negocio_id },
      JWT_SECRET, { expiresIn: '7d' }
    );
    res.json({ token, usuario: { id: user.id, nombre: user.nombre, rol: user.rol, negocio_id: user.negocio_id } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── NEGOCIOS ──────────────────────────────────────────────────────────────
app.get('/api/negocios', auth(['admin']), async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM negocios WHERE activo=1 ORDER BY nombre');
  res.json(rows);
});

app.post('/api/negocios', auth(['admin']), async (req, res) => {
  const { nombre, tipo, telefono, direccion } = req.body;
  const [r] = await pool.query('INSERT INTO negocios (nombre,tipo,telefono,direccion) VALUES (?,?,?,?)',
    [nombre, tipo, telefono, direccion]);
  res.json({ id: r.insertId, nombre });
});

// ── PRODUCTOS ─────────────────────────────────────────────────────────────
app.get('/api/productos', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  if (!nid) return res.status(400).json({ error: 'negocio_id requerido' });
  const [rows] = await pool.query(
    `SELECT *, ROUND(costo_compra/(1-merma_pct/100),2) AS costo_real,
     ROUND(IF(precio_venta>0,(precio_venta-costo_compra/(1-merma_pct/100))/precio_venta*100,0),1) AS margen_pct
     FROM productos WHERE negocio_id=? AND activo=1 ORDER BY nombre`, [nid]);
  res.json(rows);
});

app.post('/api/productos', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const { nombre, unidad, costo_compra, precio_venta, merma_pct } = req.body;
  const [r] = await pool.query(
    'INSERT INTO productos (negocio_id,nombre,unidad,costo_compra,precio_venta,merma_pct) VALUES (?,?,?,?,?,?)',
    [nid, nombre, unidad||'kg', costo_compra||0, precio_venta||0, merma_pct||0]);
  res.json({ id: r.insertId });
});

app.put('/api/productos/:id', auth(), async (req, res) => {
  const { nombre, unidad, costo_compra, precio_venta, merma_pct } = req.body;
  await pool.query(
    'UPDATE productos SET nombre=?,unidad=?,costo_compra=?,precio_venta=?,merma_pct=? WHERE id=?',
    [nombre, unidad, costo_compra, precio_venta, merma_pct, req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/productos/:id', auth(), async (req, res) => {
  await pool.query('UPDATE productos SET activo=0 WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});

// ── PEDIDOS ───────────────────────────────────────────────────────────────
app.get('/api/pedidos', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  const fecha = req.query.fecha || new Date().toISOString().split('T')[0];
  const fecha_fin = req.query.fecha_fin || fecha;
  const [rows] = await pool.query(
    `SELECT p.*, GROUP_CONCAT(CONCAT(pi.cantidad,' ',pi.unidad,' ',pi.producto_nombre) SEPARATOR ' | ') AS items_resumen
     FROM pedidos p LEFT JOIN pedido_items pi ON pi.pedido_id=p.id
     WHERE p.negocio_id=? AND DATE(p.fecha) BETWEEN ? AND ? GROUP BY p.id ORDER BY p.creado_en DESC`, [nid, fecha, fecha_fin]);
  res.json(rows);
});

app.post('/api/pedidos', auth(), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
    const { cliente_nombre, fecha, hora_entrega, pago, notas, items } = req.body;
    const total = items.reduce((s, i) => s + i.cantidad * i.precio_unitario, 0);
    const [r] = await conn.query(
      'INSERT INTO pedidos (negocio_id,cliente_nombre,fecha,hora_entrega,pago,notas,total) VALUES (?,?,?,?,?,?,?)',
      [nid, cliente_nombre, fecha, hora_entrega||null, pago||'contado', notas||'', total]);
    const pid = r.insertId;
    for (const item of items) {
      await conn.query(
        'INSERT INTO pedido_items (pedido_id,producto_nombre,cantidad,unidad,precio_unitario,subtotal) VALUES (?,?,?,?,?,?)',
        [pid, item.producto_nombre, item.cantidad, item.unidad||'kg', item.precio_unitario, item.cantidad*item.precio_unitario]);
    }
    if (pago === 'credito') {
      await conn.query(
        'INSERT INTO cuentas (negocio_id,tipo,contraparte,concepto,monto,fecha_vence) VALUES (?,?,?,?,?,DATE_ADD(?,INTERVAL 7 DAY))',
        [nid, 'cobrar', cliente_nombre, `Pedido #${pid}`, total, fecha]);
    }
    await conn.commit();
    res.json({ id: pid, total });
  } catch (e) { await conn.rollback(); res.status(500).json({ error: e.message }); }
  finally { conn.release(); }
});

app.put('/api/pedidos/:id/estado', auth(), async (req, res) => {
  await pool.query('UPDATE pedidos SET estado=? WHERE id=?', [req.body.estado, req.params.id]);
  res.json({ ok: true });
});

app.get('/api/pedidos/:id/items', auth(), async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM pedido_items WHERE pedido_id=?', [req.params.id]);
  res.json(rows);
});

// ── CUENTAS CxC / CxP ─────────────────────────────────────────────────────
app.get('/api/cuentas', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  const tipo = req.query.tipo || 'cobrar';
  await pool.query(`UPDATE cuentas SET estado='vencido' WHERE negocio_id=? AND tipo=? AND fecha_vence<CURDATE() AND estado='pendiente'`, [nid, tipo]);
  const [rows] = await pool.query(
    `SELECT *, DATEDIFF(fecha_vence, CURDATE()) AS dias_restantes FROM cuentas
     WHERE negocio_id=? AND tipo=? AND estado<>'pagado' ORDER BY fecha_vence ASC`, [nid, tipo]);
  res.json(rows);
});

app.post('/api/cuentas', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const { tipo, contraparte, concepto, monto, fecha_vence, notas } = req.body;
  const [r] = await pool.query(
    'INSERT INTO cuentas (negocio_id,tipo,contraparte,concepto,monto,fecha_vence,notas) VALUES (?,?,?,?,?,?,?)',
    [nid, tipo, contraparte, concepto, monto, fecha_vence||null, notas||'']);
  res.json({ id: r.insertId });
});

app.put('/api/cuentas/:id/pagar', auth(), async (req, res) => {
  await pool.query('UPDATE cuentas SET estado=?,fecha_pago=CURDATE() WHERE id=?',
    [req.body.parcial ? 'parcial' : 'pagado', req.params.id]);
  res.json({ ok: true });
});

// ── GASTOS FIJOS ──────────────────────────────────────────────────────────
app.get('/api/gastos', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  const [rows] = await pool.query('SELECT * FROM gastos_fijos WHERE negocio_id=? ORDER BY concepto', [nid]);
  const total = rows.reduce((s, r) => s + parseFloat(r.monto), 0);
  res.json({ items: rows, total });
});

app.post('/api/gastos', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const { concepto, monto, variable, notas } = req.body;
  const [r] = await pool.query('INSERT INTO gastos_fijos (negocio_id,concepto,monto,variable,notas) VALUES (?,?,?,?,?)',
    [nid, concepto, monto, variable||0, notas||'']);
  res.json({ id: r.insertId });
});

app.put('/api/gastos/:id', auth(), async (req, res) => {
  const { concepto, monto, variable, notas } = req.body;
  await pool.query('UPDATE gastos_fijos SET concepto=?,monto=?,variable=?,notas=? WHERE id=?',
    [concepto, monto, variable, notas, req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/gastos/:id', auth(), async (req, res) => {
  await pool.query('DELETE FROM gastos_fijos WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});

// ── REPORTE MENSUAL ───────────────────────────────────────────────────────
app.get('/api/reporte', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  const mes = req.query.mes || new Date().toISOString().substring(0, 7);
  const [ventas] = await pool.query(
    `SELECT COALESCE(SUM(total),0) AS total, COUNT(*) AS num_pedidos
     FROM pedidos WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=? AND estado<>'cancelado'`, [nid, mes]);
  const [credito] = await pool.query(
    `SELECT COALESCE(SUM(total),0) AS total FROM pedidos
     WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=? AND pago='credito' AND estado<>'cancelado'`, [nid, mes]);
  const [gastos] = await pool.query('SELECT COALESCE(SUM(monto),0) AS total FROM gastos_fijos WHERE negocio_id=?', [nid]);
  const [cxc] = await pool.query(`SELECT COALESCE(SUM(monto),0) AS total FROM cuentas WHERE negocio_id=? AND tipo='cobrar' AND estado<>'pagado'`, [nid]);
  const [cxp] = await pool.query(`SELECT COALESCE(SUM(monto),0) AS total FROM cuentas WHERE negocio_id=? AND tipo='pagar' AND estado<>'pagado'`, [nid]);
  const [top] = await pool.query(
    `SELECT pi.producto_nombre, SUM(pi.subtotal) AS total_vendido, SUM(pi.cantidad) AS total_cantidad
     FROM pedido_items pi JOIN pedidos p ON p.id=pi.pedido_id
     WHERE p.negocio_id=? AND DATE_FORMAT(p.fecha,'%Y-%m')=? GROUP BY pi.producto_nombre ORDER BY total_vendido DESC LIMIT 5`, [nid, mes]);
  const ingreso = parseFloat(ventas[0].total);
  const gasto = parseFloat(gastos[0].total);
  const utilidad = ingreso - gasto;
  res.json({
    mes, ingreso, gasto, utilidad,
    num_pedidos: ventas[0].num_pedidos,
    credito_pendiente: parseFloat(credito[0].total),
    cxc_total: parseFloat(cxc[0].total),
    cxp_total: parseFloat(cxp[0].total),
    margen_pct: ingreso > 0 ? Math.round(utilidad / ingreso * 100) : 0,
    top_productos: top
  });
});

// ── RESUMEN ADMIN ─────────────────────────────────────────────────────────
app.get('/api/admin/resumen', auth(['admin']), async (req, res) => {
  const [negocios] = await pool.query('SELECT COUNT(*) AS total FROM negocios WHERE activo=1');
  const hoy = new Date().toISOString().split('T')[0];
  const [pedidos_hoy] = await pool.query(`SELECT COUNT(*) AS total, COALESCE(SUM(total),0) AS monto FROM pedidos WHERE fecha=? AND estado<>'cancelado'`, [hoy]);
  const [cxc] = await pool.query(`SELECT COALESCE(SUM(monto),0) AS total FROM cuentas WHERE tipo='cobrar' AND estado<>'pagado'`);
  const [vencidos] = await pool.query(`SELECT COUNT(*) AS total FROM cuentas WHERE estado='vencido'`);
  res.json({
    negocios: negocios[0].total,
    pedidos_hoy: pedidos_hoy[0].total,
    ventas_hoy: parseFloat(pedidos_hoy[0].monto),
    cxc_total: parseFloat(cxc[0].total),
    alertas_vencidas: vencidos[0].total
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor corriendo en puerto ${PORT}`));

app.get('/api/clientes', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  if (!nid) return res.json([]);
  const [rows] = await pool.query('SELECT * FROM clientes WHERE negocio_id=? AND activo=1 ORDER BY nombre', [nid]);
  res.json(rows);
});

app.post('/api/clientes', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const { nombre, telefono, dias_credito, limite_credito, notas } = req.body;
  const [r] = await pool.query('INSERT INTO clientes (negocio_id,nombre,telefono,dias_credito,limite_credito,notas) VALUES (?,?,?,?,?,?)', [nid, nombre, telefono||'', dias_credito||0, limite_credito||0, notas||'']);
  res.json({ id: r.insertId });
});

app.put('/api/clientes/:id', auth(), async (req, res) => {
  const { nombre, telefono, dias_credito, limite_credito, notas } = req.body;
  await pool.query('UPDATE clientes SET nombre=?,telefono=?,dias_credito=?,limite_credito=?,notas=? WHERE id=?', [nombre, telefono||'', dias_credito||0, limite_credito||0, notas||'', req.params.id]);
  res.json({ ok: true });
});

app.get('/api/clientes/:id/productos', auth(), async (req, res) => {
  const [rows] = await pool.query('SELECT * FROM cliente_productos WHERE cliente_id=? ORDER BY producto_nombre', [req.params.id]);
  res.json(rows);
});

app.delete('/api/clientes/:id/productos/all', auth(), async (req, res) => {
  await pool.query('DELETE FROM cliente_productos WHERE cliente_id=?', [req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/cuentas/:id', auth(), async (req, res) => {
  await pool.query('DELETE FROM cuentas WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/cuentas/:id', auth(), async (req, res) => {
  await pool.query('DELETE FROM cuentas WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});

app.put('/api/negocios/:id', auth(['admin']), async (req, res) => {
  const { nombre, tipo, telefono, direccion } = req.body;
  await pool.query('UPDATE negocios SET nombre=?,tipo=?,telefono=?,direccion=? WHERE id=?',
    [nombre, tipo, telefono||'', direccion||'', req.params.id]);
  res.json({ ok: true });
});

app.get('/api/usuarios', auth(['admin']), async (req, res) => {
  const [rows] = await pool.query('SELECT id,nombre,email,rol,activo FROM usuarios ORDER BY nombre');
  res.json(rows);
});

app.post('/api/usuarios', auth(['admin']), async (req, res) => {
  const { nombre, email, password, rol } = req.body;
  const bcrypt = require('bcryptjs');
  const hash = await bcrypt.hash(password, 10);
  // Get negocio_id from admin's negocio or from request
  const negocio_id = req.user.negocio_id || req.body.negocio_id || 1;
  try {
    const [r] = await pool.query('INSERT INTO usuarios (nombre,email,password_hash,rol,negocio_id) VALUES (?,?,?,?,?)',
      [nombre, email, hash, rol||'cliente', negocio_id]);
    res.json({ id: r.insertId });
  } catch(e) {
    res.status(400).json({ error: 'El email ya existe' });
  }
});

app.put('/api/pedidos/:id', auth(), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const { cliente_nombre, fecha, hora_entrega, pago, notas, items } = req.body;
    const total = items.reduce((s,i) => s + i.cantidad * i.precio_unitario, 0);
    await conn.query('UPDATE pedidos SET cliente_nombre=?,fecha=?,hora_entrega=?,pago=?,notas=?,total=? WHERE id=?',
      [cliente_nombre, fecha, hora_entrega||null, pago, notas||'', total, req.params.id]);
    await conn.query('DELETE FROM pedido_items WHERE pedido_id=?', [req.params.id]);
    for(const item of items){
      await conn.query('INSERT INTO pedido_items (pedido_id,producto_nombre,cantidad,unidad,precio_unitario,subtotal) VALUES (?,?,?,?,?,?)',
        [req.params.id, item.producto_nombre, item.cantidad, item.unidad||'kg', item.precio_unitario, item.cantidad*item.precio_unitario]);
    }
    await conn.commit();
    res.json({ ok: true });
  } catch(e){ await conn.rollback(); res.status(500).json({ error: e.message }); }
  finally { conn.release(); }
});

app.delete('/api/clientes/:id', auth(), async (req, res) => {
  await pool.query('UPDATE clientes SET activo=0 WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});

// ── PROVEEDORES ──────────────────────────────
const provSchema = `CREATE TABLE IF NOT EXISTS proveedores (
  id INT AUTO_INCREMENT PRIMARY KEY,
  negocio_id INT NOT NULL,
  nombre VARCHAR(100) NOT NULL,
  telefono VARCHAR(20),
  contacto VARCHAR(100),
  email VARCHAR(100),
  dias_credito INT DEFAULT 0,
  limite_credito DECIMAL(10,2) DEFAULT 0,
  productos TEXT,
  notas TEXT,
  activo TINYINT DEFAULT 1,
  creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)`;
pool.query(provSchema);

app.get('/api/proveedores', auth(), async (req, res) => {
  const nid = req.user.rol==='admin' ? req.query.negocio_id : req.user.negocio_id;
  const [rows] = await pool.query('SELECT * FROM proveedores WHERE negocio_id=? AND activo=1 ORDER BY nombre', [nid]);
  res.json(rows);
});

app.post('/api/proveedores', auth(), async (req, res) => {
  const nid = req.user.rol==='admin' ? req.body.negocio_id : req.user.negocio_id;
  const {nombre,telefono,contacto,email,dias_credito,limite_credito,productos,notas} = req.body;
  const [r] = await pool.query('INSERT INTO proveedores (negocio_id,nombre,telefono,contacto,email,dias_credito,limite_credito,productos,notas) VALUES (?,?,?,?,?,?,?,?,?)',
    [nid,nombre,telefono||'',contacto||'',email||'',dias_credito||0,limite_credito||0,productos||'',notas||'']);
  res.json({id:r.insertId});
});

app.put('/api/proveedores/:id', auth(), async (req, res) => {
  const {nombre,telefono,contacto,email,dias_credito,limite_credito,productos,notas} = req.body;
  await pool.query('UPDATE proveedores SET nombre=?,telefono=?,contacto=?,email=?,dias_credito=?,limite_credito=?,productos=?,notas=? WHERE id=?',
    [nombre,telefono||'',contacto||'',email||'',dias_credito||0,limite_credito||0,productos||'',notas||'',req.params.id]);
  res.json({ok:true});
});

app.delete('/api/proveedores/:id', auth(), async (req, res) => {
  await pool.query('UPDATE proveedores SET activo=0 WHERE id=?', [req.params.id]);
  res.json({ok:true});
});

app.put('/api/cuentas/:id/parcial', auth(), async (req, res) => {
  const { monto_abono, monto_restante } = req.body;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    // Update original account with remaining amount
    await conn.query('UPDATE cuentas SET monto=?, notas=CONCAT(IFNULL(notas,""), " | Abono: $", ?) WHERE id=?',
      [monto_restante, monto_abono, req.params.id]);
    await conn.commit();
    res.json({ ok: true });
  } catch(e) {
    await conn.rollback();
    res.status(500).json({ error: e.message });
  } finally {
    conn.release();
  }
});

app.get('/api/repartidores', auth(), async (req, res) => {
  const nid = req.user.rol==='admin' ? req.query.negocio_id : req.user.negocio_id;
  const [rows] = await pool.query('SELECT * FROM repartidores WHERE negocio_id=? AND activo=1 ORDER BY nombre', [nid]);
  res.json(rows);
});

app.post('/api/repartidores', auth(), async (req, res) => {
  const nid = req.user.rol==='admin' ? req.body.negocio_id : req.user.negocio_id;
  const [r] = await pool.query('INSERT INTO repartidores (negocio_id,nombre,telefono) VALUES (?,?,?)',
    [nid, req.body.nombre, req.body.telefono||'']);
  res.json({id:r.insertId});
});

app.put('/api/repartidores/:id', auth(), async (req, res) => {
  await pool.query('UPDATE repartidores SET activo=? WHERE id=?', [req.body.activo, req.params.id]);
  res.json({ok:true});
});

// ── WHATSAPP WEBHOOK ──────────────────────────────────────────────────────
const WHATSAPP_VERIFY_TOKEN = 'fruteria_ramiro_2026';

// Verificación del webhook (requerido por Meta)
app.get('/webhook/whatsapp', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];
  if(mode === 'subscribe' && token === WHATSAPP_VERIFY_TOKEN) {
    console.log('WhatsApp webhook verificado');
    res.status(200).send(challenge);
  } else {
    res.sendStatus(403);
  }
});

// Recepción de mensajes
app.post('/webhook/whatsapp', async (req, res) => {
  res.sendStatus(200); // Responder rápido a Meta
  try {
    const body = req.body;
    if(body.object !== 'whatsapp_business_account') return;
    const entry = body.entry?.[0];
    const changes = entry?.changes?.[0];
    const message = changes?.value?.messages?.[0];
    if(!message || message.type !== 'text') return;

    const telefono = message.from;
    const texto = message.text.body;
    const timestamp = new Date().toISOString();

    console.log(`[WhatsApp] Mensaje de ${telefono}: ${texto}`);

    // Buscar cliente por teléfono
    const [clientes] = await pool.query(
      'SELECT * FROM clientes WHERE negocio_id=1 AND telefono LIKE ?',
      ['%'+telefono.slice(-10)+'%']
    );
    const cliente = clientes[0];

    // Parsear el pedido del mensaje
    const pedidoParsed = parsearPedido(texto, cliente);

    if(pedidoParsed.productos.length > 0) {
      // Buscar precios reales en la base de datos
      const [prods] = await pool.query('SELECT nombre, precio_venta FROM productos WHERE negocio_id=1 AND activo=1');
      for(const p of pedidoParsed.productos){
        const match = prods.find(pr=>pr.nombre.toLowerCase().includes(p.nombre) || p.nombre.includes(pr.nombre.toLowerCase()));
        if(match){
          p.nombre = match.nombre;
          p.precio = parseFloat(match.precio_venta);
          p.subtotal = p.cantidad * p.precio;
        }
      }
      // Crear el pedido en el sistema
      const fecha = new Date().toISOString().split('T')[0];
      const total = pedidoParsed.productos.reduce((s,p)=>s+p.subtotal,0);
      const [result] = await pool.query(
        'INSERT INTO pedidos (negocio_id,cliente_nombre,fecha,estado,pago,total,notas) VALUES (?,?,?,?,?,?,?)',
        [1, cliente?.nombre||'WhatsApp '+telefono, fecha, 'nuevo', 
         cliente?.dias_credito>0?'credito':'contado', total,
         'Pedido por WhatsApp - '+texto.substring(0,100)]
      );
      const pedidoId = result.insertId;

      for(const prod of pedidoParsed.productos) {
        await pool.query(
          'INSERT INTO pedido_items (pedido_id,producto_nombre,cantidad,unidad,precio_unitario,subtotal) VALUES (?,?,?,?,?,?)',
          [pedidoId, prod.nombre, prod.cantidad, prod.unidad, prod.precio, prod.subtotal]
        );
      }

      console.log(`[WhatsApp] Pedido #${pedidoId} creado para ${cliente?.nombre||telefono} - Total: $${total}`);
      // Aquí irá el envío de respuesta por WhatsApp cuando tengas el token
    } else {
      console.log(`[WhatsApp] Mensaje no reconocido como pedido: ${texto}`);
    }
  } catch(err) {
    console.error('[WhatsApp] Error:', err.message);
  }
});

function parsearPedido(texto, cliente) {
  const productos = [];
  const lineas = texto.toLowerCase().split(/[\n,]/);
  
  // Palabras clave a ignorar
  const ignorar = ['hola','buenos','buenas','días','tardes','noches','por','favor','me','mandas','quiero','necesito','para','las','los','gracias'];
  
  for(const linea of lineas) {
    // Buscar patrón: número + unidad + producto
    const match = linea.match(/(\d+\.?\d*)\s*(kg|kilo|kilos|pz|pieza|piezas|lt|litro|litros|manojo|manojos)?\s+(.+)/);
    if(!match) continue;
    
    const cantidad = parseFloat(match[1]);
    const unidad = match[2]?.replace(/s$/,'').replace('kilo','kg').replace('litro','L').replace('pieza','pz').replace('manojo','manojo') || 'kg';
    const nombreBuscado = match[3].trim().replace(/[^a-záéíóúüñ\s]/gi,'').trim();
    
    if(!nombreBuscado || ignorar.includes(nombreBuscado)) continue;
    
    // Buscar producto en la base de datos (aproximado)
    // Se hace en tiempo real en el endpoint
    productos.push({
      nombre: nombreBuscado,
      cantidad,
      unidad,
      precio: 0,
      subtotal: 0
    });
  }
  
  return { productos };
}

app.post('/api/usuarios/cambiar-pass', auth(), async (req, res) => {
  const { password_actual, password_nueva } = req.body;
  const bcrypt = require('bcryptjs');
  const [rows] = await pool.query('SELECT * FROM usuarios WHERE id=?', [req.user.id]);
  const user = rows[0];
  if(!user) return res.status(404).json({ error: 'Usuario no encontrado' });
  const ok = await bcrypt.compare(password_actual, user.password_hash);
  if(!ok) return res.status(400).json({ error: 'Contraseña actual incorrecta' });
  const hash = await bcrypt.hash(password_nueva, 10);
  await pool.query('UPDATE usuarios SET password_hash=? WHERE id=?', [hash, req.user.id]);
  res.json({ ok: true });
});

app.put('/api/usuarios/:id', auth(), async (req, res) => {
  const { nombre, email, rol, password } = req.body;
  const bcrypt = require('bcryptjs');
  if(password) {
    const hash = await bcrypt.hash(password, 10);
    await pool.query('UPDATE usuarios SET nombre=?,email=?,rol=?,password_hash=? WHERE id=?',
      [nombre, email, rol, hash, req.params.id]);
  } else {
    await pool.query('UPDATE usuarios SET nombre=?,email=?,rol=? WHERE id=?',
      [nombre, email, rol, req.params.id]);
  }
  res.json({ ok: true });
});

app.delete('/api/usuarios/:id', auth(), async (req, res) => {
  await pool.query('UPDATE usuarios SET activo=0 WHERE id=?', [req.params.id]);
  res.json({ ok: true });
});
