const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.static('public'));

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'saas_user',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'gestion_negocios',
  waitForConnections: true,
  connectionLimit: 10,
  dateStrings: true
});

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) { console.error('FALTA JWT_SECRET en .env — abortando'); process.exit(1); }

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
// Rate limit simple en memoria: máx 10 intentos de login por IP cada 15 min
const loginAttempts = new Map();
function loginRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip;
  const now = Date.now();
  const rec = loginAttempts.get(ip) || { count: 0, reset: now + 15*60*1000 };
  if (now > rec.reset) { rec.count = 0; rec.reset = now + 15*60*1000; }
  rec.count++;
  loginAttempts.set(ip, rec);
  if (loginAttempts.size > 5000) loginAttempts.clear(); // evitar crecimiento sin límite
  if (rec.count > 10) return res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
  next();
}

app.post('/api/login', loginRateLimit, async (req, res) => {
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

// Nota: el esquema real de `productos` no tiene columnas de inventario
// (stock_actual/stock_minimo/stock_alerta) — este catálogo es solo de precios.
app.post('/api/productos', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
    const { nombre, unidad, costo_compra, precio_venta, merma_pct } = req.body;
    const [r] = await pool.query(
      'INSERT INTO productos (negocio_id,nombre,unidad,costo_compra,precio_venta,merma_pct) VALUES (?,?,?,?,?,?)',
      [nid, nombre, unidad||'kg', costo_compra||0, precio_venta||0, merma_pct||0]);
    res.json({ id: r.insertId });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/productos/:id', auth(), async (req, res) => {
  try {
    const { nombre, unidad, costo_compra, precio_venta, merma_pct } = req.body;
    const [r] = await pool.query(
      'UPDATE productos SET nombre=?,unidad=?,costo_compra=?,precio_venta=?,merma_pct=? WHERE id=? AND negocio_id=?',
      [nombre, unidad, costo_compra, precio_venta, merma_pct, req.params.id, req.user.negocio_id]);
    if (r.affectedRows === 0) return res.status(404).json({ error: 'No encontrado' });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/productos/:id', auth(), async (req, res) => {
  await pool.query('UPDATE productos SET activo=0 WHERE id=? AND negocio_id=?', [req.params.id, req.user.negocio_id]);
  res.json({ ok: true });
});

// ── ALERTAS DE STOCK ───────────────────────────────────────────────────────
app.get('/api/productos/alertas', auth(), async (req, res) => {
  const nid = req.user.rol === 'admin' ? req.query.negocio_id : req.user.negocio_id;
  if (!nid) return res.status(400).json({ error: 'negocio_id requerido' });

  // Sin columnas de inventario en el esquema real: no hay alertas de stock que calcular.
  res.json([]);
});

app.put('/api/productos/:id/stock-minimo', auth(), async (req, res) => {
  const { stock_minimo } = req.body;
  if (!stock_minimo || stock_minimo < 0) {
    return res.status(400).json({ error: 'stock_minimo debe ser mayor o igual a 0' });
  }

  try {
    // Actualizar stock_minimo y recalcular stock_alerta
    await pool.query(
      `UPDATE productos
       SET stock_minimo=?,
           stock_alerta = IF(stock_actual < ?, 1, 0)
       WHERE id=?`,
      [stock_minimo, stock_minimo, req.params.id]
    );
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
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

    // Nota: no se valida ni descuenta stock — la tabla productos de producción no
    // maneja inventario por existencias (la frutería surte a diario), y las columnas
    // stock_actual/stock_minimo no existen en el esquema real.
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
  await pool.query('UPDATE pedidos SET estado=? WHERE id=? AND negocio_id=?', [req.body.estado, req.params.id, req.user.negocio_id]);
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
  // Un admin puede estar operando sobre un negocio distinto al de su propia
  // cuenta (req.user.negocio_id) — hay que respetar el negocio_id que envía
  // el frontend, igual que en el resto de endpoints de este módulo.
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const [r] = await pool.query('UPDATE cuentas SET estado=?,fecha_pago=CURDATE() WHERE id=? AND negocio_id=?',
    [req.body.parcial ? 'parcial' : 'pagado', req.params.id, nid]);
  if (r.affectedRows === 0) return res.status(404).json({ error: 'Cuenta no encontrada' });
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
  await pool.query('UPDATE gastos_fijos SET concepto=?,monto=?,variable=?,notas=? WHERE id=? AND negocio_id=?',
    [concepto, monto, variable, notas, req.params.id, req.user.negocio_id]);
  res.json({ ok: true });
});

app.delete('/api/gastos/:id', auth(), async (req, res) => {
  await pool.query('DELETE FROM gastos_fijos WHERE id=? AND negocio_id=?', [req.params.id, req.user.negocio_id]);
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

// ── MÓDULOS ───────────────────────────────────────────────────────────────

// Catálogo completo de módulos (público para el frontend al cargar)
app.get('/api/modulos', auth(), async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM modulos ORDER BY orden');
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Módulos habilitados para el negocio del usuario autenticado
app.get('/api/mis-modulos', auth(), async (req, res) => {
  try {
    if (req.user.rol === 'admin') {
      const [rows] = await pool.query('SELECT id FROM modulos ORDER BY orden');
      return res.json(rows.map(r => r.id));
    }
    if (!req.user.negocio_id) return res.json([]);
    const [rows] = await pool.query(
      `SELECT modulo FROM modulos_negocio WHERE negocio_id=? AND activo=1`,
      [req.user.negocio_id]
    );
    res.json(rows.map(r => r.modulo));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin: ver módulos de un negocio específico
app.get('/api/admin/negocios/:id/modulos', auth(['admin']), async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT m.*, IF(mn.modulo IS NOT NULL, 1, 0) AS habilitado
       FROM modulos m
       LEFT JOIN modulos_negocio mn ON mn.modulo = m.id AND mn.negocio_id = ? AND mn.activo=1
       ORDER BY m.orden`,
      [req.params.id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Admin: reemplazar módulos de un negocio
app.put('/api/admin/negocios/:id/modulos', auth(['admin']), async (req, res) => {
  const { modulos } = req.body;
  if (!Array.isArray(modulos)) return res.status(400).json({ error: 'modulos debe ser un array' });
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query('DELETE FROM modulos_negocio WHERE negocio_id=?', [req.params.id]);
    if (modulos.length) {
      // Construir query dinámica para múltiples inserts
      const placeholders = modulos.map(() => '(?, ?)').join(', ');
      const values = modulos.flatMap(m => [req.params.id, m]);
      await conn.query(
        `INSERT INTO modulos_negocio (negocio_id, modulo) VALUES ${placeholders}`,
        values
      );
    }
    await conn.commit();
    res.json({ ok: true, modulos });
  } catch (e) {
    await conn.rollback();
    res.status(500).json({ error: e.message });
  } finally {
    conn.release();
  }
});

// Admin: lista de negocios con sus módulos
app.get('/api/admin/negocios', auth(['admin']), async (req, res) => {
  try {
    const [negocios] = await pool.query('SELECT * FROM negocios WHERE activo=1 ORDER BY nombre');
    const [mods] = await pool.query(`SELECT negocio_id, modulo FROM modulos_negocio WHERE activo=1`);
    const modulosPorNegocio = {};
    mods.forEach(({ negocio_id, modulo }) => {
      if (!modulosPorNegocio[negocio_id]) modulosPorNegocio[negocio_id] = [];
      modulosPorNegocio[negocio_id].push(modulo);
    });
    res.json(negocios.map(n => ({ ...n, modulos: modulosPorNegocio[n.id] || [] })));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

const PORT = process.env.PORT || 3000;

// ════════════════════════════════════════════════════════════
// ENDPOINTS MYSTIC / ESTUDIO DE UÑAS
// ════════════════════════════════════════════════════════════

// ─── CATEGORÍAS DE SERVICIO ───
app.get('/api/categorias-servicio', auth(), async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT * FROM categorias_servicio WHERE negocio_id=? AND activo=1 ORDER BY orden, nombre',
      [req.user.negocio_id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── SERVICIOS ───
app.get('/api/servicios', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? (req.query.negocio_id || req.user.negocio_id) : req.user.negocio_id;
    const [rows] = await pool.query(
      `SELECT s.*, c.nombre AS categoria_nombre
       FROM servicios s
       LEFT JOIN categorias_servicio c ON s.categoria_id = c.id
       WHERE s.negocio_id=? AND s.activo=1
       ORDER BY c.orden, s.nombre`,
      [nid]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/servicios', auth(), async (req, res) => {
  try {
    const { categoria_id, nombre, descripcion, precio_local, precio_extranjero, duracion_min, costo_insumos } = req.body;
    const [r] = await pool.query(
      `INSERT INTO servicios (negocio_id, categoria_id, nombre, descripcion, precio_local, precio_extranjero, duracion_min, costo_insumos)
       VALUES (?,?,?,?,?,?,?,?)`,
      [req.user.negocio_id, categoria_id || null, nombre, descripcion || null, precio_local || 0, precio_extranjero || 0, duracion_min || 60, costo_insumos || 0]
    );
    res.json({ id: r.insertId });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/servicios/:id', auth(), async (req, res) => {
  try {
    const { categoria_id, nombre, descripcion, precio_local, precio_extranjero, duracion_min, costo_insumos, activo } = req.body;
    await pool.query(
      `UPDATE servicios SET categoria_id=?, nombre=?, descripcion=?, precio_local=?, precio_extranjero=?, duracion_min=?, costo_insumos=?, activo=?
       WHERE id=? AND negocio_id=?`,
      [categoria_id || null, nombre, descripcion || null, precio_local, precio_extranjero, duracion_min, costo_insumos || 0, activo !== undefined ? activo : 1, req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/servicios/:id', auth(), async (req, res) => {
  try {
    await pool.query(
      'UPDATE servicios SET activo=0 WHERE id=? AND negocio_id=?',
      [req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── MANICURISTAS ───
app.get('/api/manicuristas', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? (req.query.negocio_id || req.user.negocio_id) : req.user.negocio_id;
    const [rows] = await pool.query(
      'SELECT * FROM manicuristas WHERE negocio_id=? AND activo=1 ORDER BY nombre',
      [nid]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/manicuristas', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? (req.query.negocio_id || req.user.negocio_id) : req.user.negocio_id;
    const { nombre, telefono, email, comision_pct, color_calendario } = req.body;
    const [r] = await pool.query(
      `INSERT INTO manicuristas (negocio_id, nombre, telefono, email, comision_pct, color_calendario)
       VALUES (?,?,?,?,?,?)`,
      [nid, nombre, telefono || null, email || null, comision_pct || 40, color_calendario || '#B084CC']
    );
    res.json({ id: r.insertId });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/manicuristas/:id', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? (req.query.negocio_id || req.user.negocio_id) : req.user.negocio_id;
    const { nombre, telefono, email, comision_pct, color_calendario, activo } = req.body;
    await pool.query(
      `UPDATE manicuristas SET nombre=?, telefono=?, email=?, comision_pct=?, color_calendario=?, activo=?
       WHERE id=? AND negocio_id=?`,
      [nombre, telefono || null, email || null, comision_pct, color_calendario, activo !== undefined ? activo : 1, req.params.id, nid]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/manicuristas/:id', auth(), async (req, res) => {
  try {
    const nid = req.user.rol === 'admin' ? (req.query.negocio_id || req.user.negocio_id) : req.user.negocio_id;
    await pool.query(
      'UPDATE manicuristas SET activo=0 WHERE id=? AND negocio_id=?',
      [req.params.id, nid]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── RH: EXPEDIENTES ────────────────────────────────────────────────────
app.get('/api/rh/expediente/:id', auth(), async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT e.*, m.nombre, m.telefono, m.email, m.comision_pct, m.color_calendario
       FROM rh_expedientes e RIGHT JOIN manicuristas m ON m.id=e.manicurista_id
       WHERE m.id=? AND m.negocio_id=?`,
      [req.params.id, req.user.negocio_id || req.query.negocio_id]
    );
    res.json(rows[0] || {});
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/rh/expediente/:id', auth(), async (req, res) => {
  try {
    const { fecha_nacimiento, direccion, contacto_emerg_nombre, contacto_emerg_tel, contacto_emerg_rel, fecha_ingreso, tipo_contrato, notas } = req.body;
    await pool.query(
      `INSERT INTO rh_expedientes (manicurista_id, fecha_nacimiento, direccion, contacto_emerg_nombre, contacto_emerg_tel, contacto_emerg_rel, fecha_ingreso, tipo_contrato, notas)
       VALUES (?,?,?,?,?,?,?,?,?)
       ON DUPLICATE KEY UPDATE fecha_nacimiento=VALUES(fecha_nacimiento), direccion=VALUES(direccion),
       contacto_emerg_nombre=VALUES(contacto_emerg_nombre), contacto_emerg_tel=VALUES(contacto_emerg_tel),
       contacto_emerg_rel=VALUES(contacto_emerg_rel), fecha_ingreso=VALUES(fecha_ingreso),
       tipo_contrato=VALUES(tipo_contrato), notas=VALUES(notas)`,
      [req.params.id, fecha_nacimiento||null, direccion||null, contacto_emerg_nombre||null, contacto_emerg_tel||null, contacto_emerg_rel||null, fecha_ingreso||null, tipo_contrato||'comision', notas||null]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── RH: ASISTENCIAS ────────────────────────────────────────────────────
app.get('/api/rh/asistencias', auth(), async (req, res) => {
  try {
    const nid = req.user.negocio_id || req.query.negocio_id;
    const { mes, manicurista_id } = req.query;
    let sql = `SELECT a.*, m.nombre AS tecnica FROM rh_asistencias a JOIN manicuristas m ON m.id=a.manicurista_id WHERE a.negocio_id=?`;
    const params = [nid];
    if (mes) { sql += ' AND DATE_FORMAT(a.fecha,"%Y-%m")=?'; params.push(mes); }
    if (manicurista_id) { sql += ' AND a.manicurista_id=?'; params.push(manicurista_id); }
    sql += ' ORDER BY a.fecha DESC, m.nombre';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/rh/asistencias', auth(), async (req, res) => {
  try {
    const nid = req.user.negocio_id || req.query.negocio_id;
    const { manicurista_id, fecha, hora_entrada, hora_salida, estado, nota } = req.body;
    await pool.query(
      `INSERT INTO rh_asistencias (negocio_id, manicurista_id, fecha, hora_entrada, hora_salida, estado, nota)
       VALUES (?,?,?,?,?,?,?)
       ON DUPLICATE KEY UPDATE hora_entrada=VALUES(hora_entrada), hora_salida=VALUES(hora_salida), estado=VALUES(estado), nota=VALUES(nota)`,
      [nid, manicurista_id, fecha, hora_entrada||null, hora_salida||null, estado||'presente', nota||null]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── RH: INCIDENCIAS ────────────────────────────────────────────────────
app.get('/api/rh/incidencias', auth(), async (req, res) => {
  try {
    const nid = req.user.negocio_id || req.query.negocio_id;
    const { mes, manicurista_id } = req.query;
    let sql = `SELECT i.*, m.nombre AS tecnica FROM rh_incidencias i JOIN manicuristas m ON m.id=i.manicurista_id WHERE i.negocio_id=?`;
    const params = [nid];
    if (mes) { sql += ' AND DATE_FORMAT(i.fecha,"%Y-%m")=?'; params.push(mes); }
    if (manicurista_id) { sql += ' AND i.manicurista_id=?'; params.push(manicurista_id); }
    sql += ' ORDER BY i.fecha DESC';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/rh/incidencias', auth(), async (req, res) => {
  try {
    const nid = req.user.negocio_id || req.query.negocio_id;
    const { manicurista_id, fecha, tipo, descripcion, monto } = req.body;
    await pool.query(
      `INSERT INTO rh_incidencias (negocio_id, manicurista_id, fecha, tipo, descripcion, monto) VALUES (?,?,?,?,?,?)`,
      [nid, manicurista_id, fecha, tipo, descripcion||null, monto||0]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/rh/incidencias/:id', auth(), async (req, res) => {
  try {
    await pool.query('DELETE FROM rh_incidencias WHERE id=? AND negocio_id=?', [req.params.id, req.user.negocio_id]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── RH: RESUMEN MENSUAL POR TÉCNICA ────────────────────────────────────
app.get('/api/rh/resumen', auth(), async (req, res) => {
  try {
    const nid = req.user.negocio_id || req.query.negocio_id;
    const mes = req.query.mes || new Date().toISOString().slice(0,7);
    const [tecnicas] = await pool.query('SELECT id, nombre, comision_pct FROM manicuristas WHERE negocio_id=? AND activo=1', [nid]);
    const [citas] = await pool.query(
      `SELECT empleado, estado, COUNT(*) as total, SUM(precio_cobrado) as ingresos, SUM(propina) as propinas
       FROM citas WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=?
       GROUP BY empleado, estado`,
      [nid, mes]
    );
    const [asistencias] = await pool.query(
      `SELECT manicurista_id, estado, COUNT(*) as total FROM rh_asistencias WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=? GROUP BY manicurista_id, estado`,
      [nid, mes]
    );
    const [incidencias] = await pool.query(
      `SELECT manicurista_id, tipo, COUNT(*) as total, SUM(monto) as monto FROM rh_incidencias WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=? GROUP BY manicurista_id, tipo`,
      [nid, mes]
    );
    res.json({ tecnicas, citas, asistencias, incidencias, mes });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── HORARIOS DE MANICURISTA ───
app.get('/api/horarios-manicurista/:id', auth(), async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT h.* FROM horarios_manicurista h
       JOIN manicuristas m ON m.id = h.manicurista_id
       WHERE h.manicurista_id=? AND m.negocio_id=?
       ORDER BY dia_semana, hora_inicio`,
      [req.params.id, req.user.negocio_id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/horarios-manicurista/:id', auth(), async (req, res) => {
  // Body: { horarios: [{dia_semana, hora_inicio, hora_fin}, ...] }
  // Reemplaza todos los horarios del manicurista
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    // Verificar que el manicurista pertenece al negocio
    const [check] = await conn.query(
      'SELECT id FROM manicuristas WHERE id=? AND negocio_id=?',
      [req.params.id, req.user.negocio_id]
    );
    if (!check.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Manicurista no encontrada' });
    }
    await conn.query('DELETE FROM horarios_manicurista WHERE manicurista_id=?', [req.params.id]);
    for (const h of (req.body.horarios || [])) {
      await conn.query(
        'INSERT INTO horarios_manicurista (manicurista_id, dia_semana, hora_inicio, hora_fin) VALUES (?,?,?,?)',
        [req.params.id, h.dia_semana, h.hora_inicio, h.hora_fin]
      );
    }
    await conn.commit();
    res.json({ ok: true });
  } catch (e) {
    await conn.rollback();
    res.status(500).json({ error: e.message });
  } finally {
    conn.release();
  }
});

// ─── CITAS ───
app.get('/api/citas', auth(), async (req, res) => {
  try {
    const { fecha, desde, hasta, manicurista_id, estado, cliente_id } = req.query;
    let sql = `SELECT c.*, COALESCE(cl.nombre, c.cliente_nombre) AS cliente_nombre, cl.telefono AS cliente_telefono,
                      m.nombre AS manicurista_nombre, m.color_calendario
               FROM citas c
               LEFT JOIN clientes cl ON c.cliente_id = cl.id
               LEFT JOIN manicuristas m ON c.manicurista_id = m.id
               WHERE c.negocio_id=?`;
    const params = [req.user.negocio_id];
    if (fecha) { sql += ' AND c.fecha=?'; params.push(fecha); }
    if (desde) { sql += ' AND c.fecha>=?'; params.push(desde); }
    if (hasta) { sql += ' AND c.fecha<=?'; params.push(hasta); }
    if (manicurista_id) { sql += ' AND c.manicurista_id=?'; params.push(manicurista_id); }
    if (estado) { sql += ' AND c.estado=?'; params.push(estado); }
    if (cliente_id) { sql += ' AND c.cliente_id=?'; params.push(cliente_id); }
    sql += ' ORDER BY c.fecha, c.hora_inicio';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── RE-VINCULACIÓN MANUAL DE CITAS ANTIGUAS ────────────────────────────────
// IMPORTANTE: estas rutas literales deben ir ANTES de '/api/citas/:id' — si no,
// Express interpreta 'sin-vincular' como si fuera el :id y nunca llegan aquí.
// Historial importado sin cliente_id: agrupamos por nombre de texto para que
// el usuario vincule una vez por nombre en vez de cita por cita.

// Lista de nombres pendientes de vincular, agrupados
app.get('/api/citas/sin-vincular', auth(), async (req, res) => {
  try {
    const { q } = req.query;
    let sql = `SELECT MAX(cliente_nombre) AS cliente_nombre, COUNT(*) AS num_citas,
                 MIN(fecha) AS primera_fecha, MAX(fecha) AS ultima_fecha
               FROM citas
               WHERE negocio_id=? AND cliente_id IS NULL AND cliente_nombre IS NOT NULL AND cliente_nombre<>''`;
    const params = [req.user.negocio_id];
    if (q) { sql += ' AND cliente_nombre LIKE ?'; params.push(`%${q}%`); }
    sql += ' GROUP BY LOWER(TRIM(cliente_nombre)) ORDER BY num_citas DESC, cliente_nombre LIMIT 300';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Vincula todas las citas de un nombre de texto a una clienta real
app.post('/api/citas/vincular-nombre', auth(), async (req, res) => {
  try {
    const { cliente_nombre, cliente_id } = req.body;
    if (!cliente_nombre || !cliente_id) {
      return res.status(400).json({ error: 'cliente_nombre y cliente_id son requeridos' });
    }
    const [[cl]] = await pool.query(
      'SELECT id FROM clientes WHERE id=? AND negocio_id=?', [cliente_id, req.user.negocio_id]
    );
    if (!cl) return res.status(404).json({ error: 'Clienta no encontrada' });
    const [r] = await pool.query(
      `UPDATE citas SET cliente_id=?
       WHERE negocio_id=? AND cliente_id IS NULL AND LOWER(TRIM(cliente_nombre))=LOWER(TRIM(?))`,
      [cliente_id, req.user.negocio_id, cliente_nombre]
    );
    res.json({ ok: true, actualizadas: r.affectedRows });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/citas/:id', auth(), async (req, res) => {
  try {
    const [citas] = await pool.query(
      `SELECT c.*, COALESCE(cl.nombre, c.cliente_nombre) AS cliente_nombre, cl.telefono AS cliente_telefono,
              m.nombre AS manicurista_nombre
       FROM citas c
       LEFT JOIN clientes cl ON c.cliente_id = cl.id
       LEFT JOIN manicuristas m ON c.manicurista_id = m.id
       WHERE c.id=? AND c.negocio_id=?`,
      [req.params.id, req.user.negocio_id]
    );
    if (!citas.length) return res.status(404).json({ error: 'Cita no encontrada' });
    res.json(citas[0]);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/citas', auth(), async (req, res) => {
  try {
    const { cliente_id, manicurista_id, fecha, hora_inicio, tipo_cliente, notas, servicios } = req.body;
    const serviciosList = servicios || [];
    const precio = serviciosList.reduce((s, x) => s + Number(x.precio_aplicado || 0), 0);
    const loc_ex = tipo_cliente === 'extranjera' ? 'EXT' : 'LOC';

    // Obtener nombres para desnormalizar
    let cliente_nombre = null, servicio_nombre = null, empleado = null, duracion_min = 0;
    if (cliente_id) {
      const [[cl]] = await pool.query('SELECT nombre FROM clientes WHERE id=?', [cliente_id]);
      if (cl) cliente_nombre = cl.nombre;
    }
    if (serviciosList.length) {
      const ids = serviciosList.map(s => s.servicio_id).filter(Boolean);
      if (ids.length) {
        const [svs] = await pool.query('SELECT nombre, duracion_min FROM servicios WHERE id IN (?)', [ids]);
        servicio_nombre = svs.map(s => s.nombre).join(' + ');
        duracion_min = svs.reduce((s, x) => s + (x.duracion_min || 0), 0);
      }
    }
    if (!duracion_min) duracion_min = 60;
    const servicio = serviciosList[0] || {};
    if (manicurista_id) {
      const [[mn]] = await pool.query('SELECT nombre FROM manicuristas WHERE id=?', [manicurista_id]);
      if (mn) empleado = mn.nombre;
    }

    // Calcular hora_fin_estimada
    let hora_fin_estimada = null;
    if (hora_inicio) {
      const [h, m] = hora_inicio.split(':').map(Number);
      const total_min = Math.min(h * 60 + m + duracion_min, 23*60 + 59); // tope 23:59
      hora_fin_estimada = String(Math.floor(total_min/60)).padStart(2,'0') + ':' + String(total_min%60).padStart(2,'0') + ':00';
    }

    // Validar doble reserva: misma manicurista, mismo día, horarios que se traslapan
    if (manicurista_id && fecha && hora_inicio && hora_fin_estimada) {
      const [choques] = await pool.query(
        `SELECT id, cliente_nombre, hora_inicio FROM citas
         WHERE negocio_id=? AND manicurista_id=? AND fecha=?
           AND estado NOT IN ('cancelada','no_asistio')
           AND hora_inicio < ? AND hora_fin_estimada > ?`,
        [req.user.negocio_id, manicurista_id, fecha, hora_fin_estimada, hora_inicio]
      );
      if (choques.length) {
        return res.status(409).json({
          error: `La técnica ya tiene cita a las ${String(choques[0].hora_inicio).slice(0,5)} con ${choques[0].cliente_nombre || 'otra clienta'}`
        });
      }
    }

    const [r] = await pool.query(
      `INSERT INTO citas (negocio_id, cliente_id, cliente_nombre, servicio_id, servicio_nombre,
                         manicurista_id, empleado, fecha, hora_inicio, hora_fin_estimada,
                         loc_ex, precio_base, estado, notas)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'pendiente',?)`,
      [req.user.negocio_id, cliente_id || null, cliente_nombre, servicio.servicio_id || null,
       servicio_nombre, manicurista_id || null, empleado, fecha, hora_inicio, hora_fin_estimada,
       loc_ex, precio, notas || null]
    );
    res.json({ id: r.insertId, total: precio });

    // Confirmación por WhatsApp (no bloquea la respuesta; silencioso si no está configurado)
    if (cliente_id) {
      enviarConfirmacionCita(r.insertId, req.user.negocio_id).catch(e =>
        console.error('Error enviando confirmación WhatsApp:', e.message));
    }
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ─── RESERVAS PÚBLICAS (landing page) ───
// Endpoint sin JWT para que un formulario externo (landing) pueda crear una
// cita directamente. Protegido por API key compartida + límite de solicitudes
// por IP, ya que la clave viaja en JS del lado del cliente y no es secreta de verdad.
const landingRateLimit = new Map(); // ip -> [timestamps]
function landingRateLimited(ip) {
  const ahora = Date.now();
  const ventana = 60 * 1000; // 1 minuto
  const maxPorMinuto = 5;
  const arr = (landingRateLimit.get(ip) || []).filter(t => ahora - t < ventana);
  arr.push(ahora);
  landingRateLimit.set(ip, arr);
  return arr.length > maxPorMinuto;
}

async function crearReservaLanding({ negocio_id, servicio, fecha, hora, nombre, telefono, email }) {
  if (!negocio_id || !servicio || !fecha || !hora || !nombre || !telefono) {
    const err = new Error('Faltan datos: negocio_id, servicio, fecha, hora, nombre y telefono son requeridos');
    err.status = 400;
    throw err;
  }

  // Buscar o crear cliente por teléfono
  let cliente_id = null;
  const [[clienteExistente]] = await pool.query(
    'SELECT id FROM clientes WHERE negocio_id=? AND telefono=? LIMIT 1',
    [negocio_id, String(telefono).trim()]
  );
  if (clienteExistente) {
    cliente_id = clienteExistente.id;
  } else {
    const [rCliente] = await pool.query(
      'INSERT INTO clientes (negocio_id, nombre, telefono, como_encontro) VALUES (?,?,?,?)',
      [negocio_id, String(nombre).trim(), String(telefono).trim(), 'landing page']
    );
    cliente_id = rCliente.insertId;
  }

  // Buscar el servicio por nombre (coincidencia exacta o parcial, insensible a mayúsculas)
  const [servicioMatch] = await pool.query(
    'SELECT id, nombre, duracion_min, precio FROM servicios WHERE negocio_id=? AND activo=1 AND LOWER(nombre) LIKE LOWER(?) LIMIT 1',
    [negocio_id, `%${servicio}%`]
  );
  const sv = servicioMatch[0] || null;
  const duracion_min = sv?.duracion_min || 60;

  const [h, m] = String(hora).split(':').map(Number);
  const total_min = Math.min(h * 60 + (m || 0) + duracion_min, 23 * 59 + 59);
  const hora_fin_estimada = String(Math.floor(total_min / 60)).padStart(2, '0') + ':' + String(total_min % 60).padStart(2, '0') + ':00';

  const notas = email ? `Reserva desde landing page. Email: ${email}` : 'Reserva desde landing page.';

  const [r] = await pool.query(
    `INSERT INTO citas (negocio_id, cliente_id, cliente_nombre, servicio_id, servicio_nombre,
                       fecha, hora_inicio, hora_fin_estimada, precio_base, estado, notas)
     VALUES (?,?,?,?,?,?,?,?,?, 'pendiente', ?)`,
    [negocio_id, cliente_id, String(nombre).trim(), sv?.id || null, sv?.nombre || servicio,
     fecha, hora, hora_fin_estimada, sv?.precio || 0, notas]
  );

  enviarConfirmacionCita(r.insertId, negocio_id).catch(e =>
    console.error('Error enviando confirmación WhatsApp (landing):', e.message));

  return r.insertId;
}

// Endpoint genérico (requiere x-api-key) — para integraciones externas fuera de este VPS
app.post('/api/public/reservas', async (req, res) => {
  const apiKey = req.headers['x-api-key'];
  if (!process.env.LANDING_API_KEY || apiKey !== process.env.LANDING_API_KEY) {
    return res.status(401).json({ error: 'API key inválida' });
  }
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress;
  if (landingRateLimited(ip)) {
    return res.status(429).json({ error: 'Demasiadas solicitudes, intenta en un minuto' });
  }
  try {
    const id = await crearReservaLanding(req.body);
    res.status(201).json({ ok: true, id });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message });
  }
});

// Endpoint específico para la landing de Mystic Nails, servida en este mismo VPS.
// No requiere x-api-key: al vivir en el mismo servidor, el navegador nunca tiene que
// enviar un secreto — la protección es el negocio_id fijo + límite de solicitudes por IP.
app.post('/api/landing/mystic-nails/reservas', async (req, res) => {
  const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress;
  if (landingRateLimited(ip)) {
    return res.status(429).json({ error: 'Demasiadas solicitudes, intenta en un minuto' });
  }
  try {
    const id = await crearReservaLanding({ ...req.body, negocio_id: 2 });
    res.status(201).json({ ok: true, id });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message });
  }
});

app.put('/api/citas/:id', auth(), async (req, res) => {
  try {
    const { cliente_id, manicurista_id, fecha, hora_inicio, hora_fin, tipo_cliente, estado, total, notas, cliente_nombre, servicio_nombre } = req.body;
    // Actualizar nombre de empleado desnormalizado si cambia la manicurista
    let empleado = null;
    if (manicurista_id) {
      const [[mn]] = await pool.query('SELECT nombre FROM manicuristas WHERE id=? AND negocio_id=?', [manicurista_id, req.user.negocio_id]);
      if (mn) empleado = mn.nombre;
    }
    const sets = ['cliente_id=?', 'manicurista_id=?', 'fecha=?', 'hora_inicio=?', 'hora_fin_estimada=?', 'loc_ex=?', 'precio_base=?', 'notas=?'];
    const params = [cliente_id || null, manicurista_id || null, fecha, hora_inicio, hora_fin || null,
                    tipo_cliente === 'extranjera' ? 'EXT' : 'LOC', total || 0, notas || null];
    if (empleado) { sets.push('empleado=?'); params.push(empleado); }
    if (estado) { sets.push('estado=?'); params.push(estado); }
    // Solo aplican si la cita no tiene clienta vinculada (si tiene cliente_id, su nombre
    // real vive en la tabla clientes y se edita desde ahí, no aquí)
    if (cliente_nombre && !cliente_id) { sets.push('cliente_nombre=?'); params.push(cliente_nombre); }
    if (servicio_nombre) { sets.push('servicio_nombre=?'); params.push(servicio_nombre); }
    params.push(req.params.id, req.user.negocio_id);
    await pool.query(`UPDATE citas SET ${sets.join(', ')} WHERE id=? AND negocio_id=?`, params);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/citas/:id', auth(), async (req, res) => {
  try {
    await pool.query(
      "UPDATE citas SET estado='cancelada' WHERE id=? AND negocio_id=?",
      [req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Cambio rápido de estado (check-in desde Vista Hoy)
app.put('/api/citas/:id/estado', auth(), async (req, res) => {
  try {
    const { estado } = req.body;
    const validos = ['pendiente', 'confirmada', 'en_curso', 'completada', 'cancelada', 'no_asistio'];
    if (!validos.includes(estado)) return res.status(400).json({ error: 'Estado inválido' });
    const [r] = await pool.query(
      'UPDATE citas SET estado=? WHERE id=? AND negocio_id=?',
      [estado, req.params.id, req.user.negocio_id]
    );
    if (r.affectedRows === 0) return res.status(404).json({ error: 'No encontrada' });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Mover cita (drag & drop en la vista Semana): solo toca fecha/hora/técnica,
// preserva duración, precio, notas y todo lo demás. No bloquea por conflicto
// de horario (a diferencia de crear una cita nueva) — solo lo reporta, para
// que la técnica pueda decidir si de verdad quiere dos citas encimadas.
app.put('/api/citas/:id/mover', auth(), async (req, res) => {
  try {
    const { fecha, hora_inicio, manicurista_id } = req.body;
    if (!fecha || !hora_inicio) return res.status(400).json({ error: 'fecha y hora_inicio son requeridos' });

    const [[cita]] = await pool.query(
      'SELECT * FROM citas WHERE id=? AND negocio_id=?',
      [req.params.id, req.user.negocio_id]
    );
    if (!cita) return res.status(404).json({ error: 'Cita no encontrada' });

    const toMin = h => { if (!h) return null; const [hh, mm] = String(h).split(':').map(Number); return hh * 60 + mm; };
    const iniOriginal = toMin(cita.hora_inicio);
    const finOriginal = toMin(cita.hora_fin_estimada);
    const duracion = (iniOriginal != null && finOriginal != null && finOriginal > iniOriginal) ? (finOriginal - iniOriginal) : 60;

    const [h, m] = hora_inicio.split(':').map(Number);
    const nuevoIniMin = h * 60 + m;
    const nuevoFinMin = Math.min(nuevoIniMin + duracion, 23 * 60 + 59);
    const horaFinEstimada = String(Math.floor(nuevoFinMin / 60)).padStart(2, '0') + ':' + String(nuevoFinMin % 60).padStart(2, '0') + ':00';
    const horaInicioSql = hora_inicio.length === 5 ? hora_inicio + ':00' : hora_inicio;

    const nuevaTecnicaId = manicurista_id || cita.manicurista_id;
    let empleado = cita.empleado;
    if (manicurista_id && Number(manicurista_id) !== cita.manicurista_id) {
      const [[mn]] = await pool.query('SELECT nombre FROM manicuristas WHERE id=? AND negocio_id=?', [manicurista_id, req.user.negocio_id]);
      if (mn) empleado = mn.nombre;
    }

    // Solo informativo: no bloquea el movimiento
    const [choques] = await pool.query(
      `SELECT id, cliente_nombre, hora_inicio FROM citas
       WHERE negocio_id=? AND manicurista_id=? AND fecha=? AND id<>?
         AND estado NOT IN ('cancelada','no_asistio')
         AND hora_inicio < ? AND hora_fin_estimada > ?`,
      [req.user.negocio_id, nuevaTecnicaId, fecha, req.params.id, horaFinEstimada, horaInicioSql]
    );

    await pool.query(
      `UPDATE citas SET fecha=?, hora_inicio=?, hora_fin_estimada=?, manicurista_id=?, empleado=?
       WHERE id=? AND negocio_id=?`,
      [fecha, horaInicioSql, horaFinEstimada, nuevaTecnicaId, empleado, req.params.id, req.user.negocio_id]
    );

    res.json({
      ok: true,
      conflicto: choques.length
        ? `Se encima con ${choques[0].cliente_nombre || 'otra clienta'} a las ${String(choques[0].hora_inicio).slice(0, 5)}`
        : null
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Eliminar cita permanentemente
app.delete('/api/citas/:id/eliminar', auth(), async (req, res) => {
  try {
    const [r] = await pool.query(
      'DELETE FROM citas WHERE id=? AND negocio_id=?',
      [req.params.id, req.user.negocio_id]
    );
    if (r.affectedRows === 0) return res.status(404).json({ error: 'No encontrada' });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── DISPONIBILIDAD ───
app.get('/api/disponibilidad', auth(), async (req, res) => {
  try {
    const { manicurista_id, fecha, duracion_min } = req.query;
    if (!manicurista_id || !fecha) return res.status(400).json({ error: 'manicurista_id y fecha son requeridos' });
    // Día de la semana (MySQL: DAYOFWEEK devuelve 1=Dom ... 7=Sab; nuestro schema usa 0=Dom..6=Sab)
    const [[{ dia_semana }]] = await pool.query('SELECT DAYOFWEEK(?) - 1 AS dia_semana', [fecha]);
    // Horario del día
    const [horarios] = await pool.query(
      `SELECT h.hora_inicio, h.hora_fin FROM horarios_manicurista h
       JOIN manicuristas m ON m.id = h.manicurista_id
       WHERE h.manicurista_id=? AND h.dia_semana=? AND m.negocio_id=?`,
      [manicurista_id, dia_semana, req.user.negocio_id]
    );
    // Citas del día (excluyendo canceladas)
    const [ocupado] = await pool.query(
      `SELECT hora_inicio, hora_fin_estimada AS hora_fin FROM citas
       WHERE manicurista_id=? AND fecha=? AND negocio_id=? AND estado NOT IN ('cancelada','no_asistio')
       ORDER BY hora_inicio`,
      [manicurista_id, fecha, req.user.negocio_id]
    );

    // Generar slots de duracion_min dentro del horario del dia
    const slots = [];
    const dur = Number(duracion_min) || 60;
    for (const h of horarios) {
      const [sh, sm] = h.hora_inicio.split(':').map(Number);
      const [eh, em] = h.hora_fin.split(':').map(Number);
      let cur = sh * 60 + sm;
      const end = eh * 60 + em;
      while (cur + dur <= end) {
        const ini = String(Math.floor(cur/60)).padStart(2,'0') + ':' + String(cur%60).padStart(2,'0');
        const fin = String(Math.floor((cur+dur)/60)).padStart(2,'0') + ':' + String((cur+dur)%60).padStart(2,'0');
        // Verificar que no choque con cita existente
        const libre = ocupado.every(oc => {
          const [oh, om] = oc.hora_inicio.split(':').map(Number);
          const [fh, fm] = (oc.hora_fin||fin).split(':').map(Number);
          const oIni = oh*60+om, oFin = fh*60+fm;
          return (cur+dur <= oIni) || (cur >= oFin);
        });
        if (libre) slots.push({ hora_inicio: ini+':00', hora_fin: fin+':00' });
        cur += 30;
      }
    }
    res.json({ dia_semana, horarios, ocupado, slots });
  } catch (e) { res.status(500).json({ error: e.message }); }
});


// ════════════════════════════════════════════════════════════
// TOUCH UP + DEPÓSITO
// ════════════════════════════════════════════════════════════

// GET reglas touch up del negocio
app.get('/api/touch-up-reglas', auth(), async (req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, dias_min, dias_max, descuento_pct, activo FROM touch_up_reglas WHERE negocio_id=? ORDER BY dias_min',
      [req.user.negocio_id]
    );
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PUT reemplazar todas las reglas (body: { reglas: [{dias_min, dias_max, descuento_pct}, ...] })
app.put('/api/touch-up-reglas', auth(['admin']), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.query('DELETE FROM touch_up_reglas WHERE negocio_id=?', [req.user.negocio_id]);
    for (const r of (req.body.reglas || [])) {
      await conn.query(
        'INSERT INTO touch_up_reglas (negocio_id, dias_min, dias_max, descuento_pct) VALUES (?,?,?,?)',
        [req.user.negocio_id, r.dias_min, r.dias_max, r.descuento_pct]
      );
    }
    await conn.commit();
    res.json({ ok: true });
  } catch (e) {
    await conn.rollback();
    res.status(500).json({ error: e.message });
  } finally { conn.release(); }
});

// GET touch-up-check: devuelve si el cliente tiene descuento aplicable hoy/fecha
app.get('/api/touch-up-check', auth(), async (req, res) => {
  try {
    const { cliente_id, fecha } = req.query;
    if (!cliente_id || !fecha) {
      return res.status(400).json({ error: 'cliente_id y fecha son requeridos' });
    }
    // Si la clienta tiene una fecha de última visita corregida a mano, esa manda
    // sobre lo calculado por citas (útil mientras haya historial mal vinculado)
    const [[cl]] = await pool.query(
      'SELECT ultima_visita_manual FROM clientes WHERE id=? AND negocio_id=?',
      [cliente_id, req.user.negocio_id]
    );
    let ultima;
    if (cl?.ultima_visita_manual) {
      const [[r]] = await pool.query(
        'SELECT DATEDIFF(?, ?) AS dias', [fecha, cl.ultima_visita_manual]
      );
      ultima = { id: null, fecha: cl.ultima_visita_manual, dias: r.dias };
    } else {
      // Buscar última cita completada de ese cliente (citas guarda servicio_id/nombre
      // directo, sin tabla intermedia cita_servicios)
      const [ultimas] = await pool.query(
        `SELECT id, fecha, DATEDIFF(?, fecha) AS dias
         FROM citas
         WHERE cliente_id=? AND negocio_id=? AND estado='completada' AND fecha < ?
         ORDER BY fecha DESC LIMIT 1`,
        [fecha, cliente_id, req.user.negocio_id, fecha]
      );
      if (!ultimas.length) {
        return res.json({ aplica: false, motivo: 'Sin visitas previas' });
      }
      ultima = ultimas[0];
    }
    // TODO: la tabla touch_up_reglas no existe en esta base de datos — pendiente
    // de creación explícita para poder aplicar descuentos automáticos por recurrencia.
    res.json({
      aplica: false,
      motivo: `Última visita hace ${ultima.dias} días (reglas de touch up aún no configuradas)`,
      dias_desde_ultima: ultima.dias,
      ultima_cita_id: ultima.id,
      ultima_fecha: ultima.fecha
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── ACCIONES DE CITA (belleza) ────────────────────────────────────────────

// Completar cita
app.put('/api/citas/:id/completar', auth(), async (req, res) => {
  try {
    const { propina, metodo_pago } = req.body;
    const [[cita]] = await pool.query(
      'SELECT * FROM citas WHERE id=? AND negocio_id=?',
      [req.params.id, req.user.negocio_id]
    );
    if (!cita) return res.status(404).json({ error: 'Cita no encontrada' });
    const cobrado = Number(cita.precio_cobrado || cita.precio_base || 0);
    // efectivo/cuenta según método de pago (columnas reales de la tabla)
    const esEfectivo = (metodo_pago || 'efectivo') === 'efectivo';
    await pool.query(
      `UPDATE citas SET estado='completada', propina=?, precio_cobrado=?, efectivo=?, cuenta=?, hora_fin_real=CURTIME()
       WHERE id=? AND negocio_id=?`,
      [propina || 0, cobrado, esEfectivo ? cobrado : 0, esEfectivo ? 0 : cobrado, req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true, total_cobrado: cobrado + Number(propina || 0) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Cancelar cita
app.put('/api/citas/:id/cancelar', auth(), async (req, res) => {
  try {
    const { motivo } = req.body;
    await pool.query(
      `UPDATE citas SET estado='cancelada', notas=CONCAT(COALESCE(notas,''), ' | Cancelada: ', ?)
       WHERE id=? AND negocio_id=?`,
      [motivo || 'Sin motivo', req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Marcar no-show
app.put('/api/citas/:id/no-show', auth(), async (req, res) => {
  try {
    await pool.query(
      "UPDATE citas SET estado='no_asistio' WHERE id=? AND negocio_id=?",
      [req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── CLIENTAS (salón de belleza) ───────────────────────────────────────────

// Buscar clientas con total gastado
app.get('/api/clientas', auth(), async (req, res) => {
  try {
    const { q } = req.query;
    let sql = `SELECT cl.*,
                 COALESCE(SUM(c.precio_cobrado),0) AS total_gastado,
                 COUNT(c.id) AS num_citas,
                 COALESCE(cl.ultima_visita_manual, MAX(c.fecha)) AS ultima_visita,
                 (cl.ultima_visita_manual IS NOT NULL) AS ultima_visita_es_manual
               FROM clientes cl
               LEFT JOIN citas c ON c.cliente_id = cl.id AND c.estado='completada'
               WHERE cl.negocio_id=? AND cl.activo=1`;
    const params = [req.user.negocio_id];
    if (q) { sql += ' AND (cl.nombre LIKE ? OR cl.telefono LIKE ?)'; params.push(`%${q}%`, `%${q}%`); }
    sql += ' GROUP BY cl.id ORDER BY ultima_visita IS NULL, ultima_visita DESC, cl.nombre LIMIT 300';
    const [rows] = await pool.query(sql, params);
    res.json(rows);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Editar (o limpiar) la fecha manual de última visita — sobreescribe el cálculo automático
app.put('/api/clientas/:id/ultima-visita', auth(), async (req, res) => {
  try {
    const { fecha } = req.body; // fecha 'YYYY-MM-DD', o null para volver al cálculo automático
    const [r] = await pool.query(
      'UPDATE clientes SET ultima_visita_manual=? WHERE id=? AND negocio_id=?',
      [fecha || null, req.params.id, req.user.negocio_id]
    );
    if (r.affectedRows === 0) return res.status(404).json({ error: 'Clienta no encontrada' });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Crear o recuperar clienta por teléfono (upsert)
app.post('/api/clientas', auth(), async (req, res) => {
  try {
    const { nombre, telefono, instagram, tipo_cliente, como_encontro } = req.body;
    // Buscar si ya existe por teléfono en este negocio
    const [existing] = await pool.query(
      'SELECT id FROM clientes WHERE negocio_id=? AND telefono=? AND activo=1 LIMIT 1',
      [req.user.negocio_id, telefono]
    );
    if (existing.length) {
      // Actualizar campos de belleza si cambiaron
      await pool.query(
        'UPDATE clientes SET tipo_cliente=?, instagram=COALESCE(?,instagram) WHERE id=?',
        [tipo_cliente || 'local', instagram || null, existing[0].id]
      );
      return res.json({ id: existing[0].id, existente: true });
    }
    const [r] = await pool.query(
      'INSERT INTO clientes (negocio_id, nombre, telefono, tipo_cliente, instagram, como_encontro) VALUES (?,?,?,?,?,?)',
      [req.user.negocio_id, nombre, telefono || '', tipo_cliente || 'local', instagram || null, como_encontro || 'admin']
    );
    res.json({ id: r.insertId, existente: false });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── LIQUIDACIONES ─────────────────────────────────────────────────────────

// Calcular liquidaciones del mes por manicurista
app.get('/api/liquidaciones', auth(), async (req, res) => {
  try {
    const mes = req.query.mes || new Date().toISOString().slice(0, 7);
    const [liquidaciones] = await pool.query(
      `SELECT m.id AS manicurista_id, m.nombre AS manicurista_nombre, m.comision_pct,
              COUNT(c.id) AS num_citas_completadas,
              COALESCE(SUM(c.precio_cobrado), 0) AS total_ingresos,
              COALESCE(SUM(c.precio_cobrado * m.comision_pct / 100), 0) AS total_a_pagar
       FROM manicuristas m
       LEFT JOIN citas c ON c.manicurista_id = m.id
              AND DATE_FORMAT(c.fecha,'%Y-%m')=?
              AND c.estado='completada'
              AND c.negocio_id=?
       WHERE m.negocio_id=? AND m.activo=1
       GROUP BY m.id ORDER BY m.nombre`,
      [mes, req.user.negocio_id, req.user.negocio_id]
    );
    // Verificar si el mes ya está cerrado
    const [cierre] = await pool.query(
      'SELECT cerrado_en FROM liquidaciones_cierres WHERE negocio_id=? AND mes=?',
      [req.user.negocio_id, mes]
    );
    res.json({ mes, liquidaciones, cerrado: cierre.length > 0, cerrado_en: cierre[0]?.cerrado_en || null });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Distribución de ingresos: cuánto se va en comisiones, gastos fijos y deudas,
// y cuánto queda disponible para el dueño (invertir o vivir)
app.get('/api/finanzas/distribucion', auth(), async (req, res) => {
  try {
    const mes = req.query.mes || new Date().toISOString().slice(0, 7);
    const nid = req.user.negocio_id;

    const [[ingresos]] = await pool.query(
      `SELECT COALESCE(SUM(c.precio_cobrado), 0) AS ingresos,
              COALESCE(SUM(c.precio_cobrado * m.comision_pct / 100), 0) AS comisiones
       FROM citas c JOIN manicuristas m ON m.id = c.manicurista_id
       WHERE c.negocio_id=? AND DATE_FORMAT(c.fecha,'%Y-%m')=? AND c.estado='completada'`,
      [nid, mes]
    );
    const [[gastos]] = await pool.query(
      'SELECT COALESCE(SUM(monto), 0) AS gastos_fijos FROM gastos_fijos WHERE negocio_id=?', [nid]
    );
    const [[deudas]] = await pool.query(
      `SELECT COALESCE(SUM(monto), 0) AS deudas_pendientes FROM cuentas
       WHERE negocio_id=? AND tipo='pagar' AND estado<>'pagado'`, [nid]
    );

    const ingresosNum = parseFloat(ingresos.ingresos);
    const comisionesNum = parseFloat(ingresos.comisiones);
    const gastosNum = parseFloat(gastos.gastos_fijos);
    const deudasNum = parseFloat(deudas.deudas_pendientes);
    const disponible = ingresosNum - comisionesNum - gastosNum - deudasNum;

    res.json({
      mes, ingresos: ingresosNum, comisiones: comisionesNum,
      gastos_fijos: gastosNum, deudas_pendientes: deudasNum, disponible,
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Cerrar mes de liquidaciones
app.post('/api/liquidaciones/:mes/cerrar', auth(), async (req, res) => {
  try {
    await pool.query(
      'INSERT IGNORE INTO liquidaciones_cierres (negocio_id, mes, cerrado_por) VALUES (?,?,?)',
      [req.user.negocio_id, req.params.mes, req.user.id]
    );
    res.json({ ok: true, mes: req.params.mes });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── DASHBOARD MENSUAL (belleza) ───────────────────────────────────────────

app.get('/api/dashboard/mensual', auth(), async (req, res) => {
  try {
    const mes = req.query.mes || new Date().toISOString().slice(0, 7);
    const nid = req.user.negocio_id;
    const [[totales]] = await pool.query(
      `SELECT
         COALESCE(SUM(total_cobrado), 0)                                        AS ingresos_brutos,
         COALESCE(SUM(total_cobrado * (SELECT comision_pct FROM manicuristas WHERE id=c.manicurista_id AND negocio_id=?) / 100), 0) AS comisiones_pagadas,
         COUNT(*)                                                                AS citas_totales,
         COALESCE(SUM(propina), 0)                                              AS propinas_totales
       FROM citas c
       WHERE negocio_id=? AND DATE_FORMAT(fecha,'%Y-%m')=? AND estado='completada'`,
      [nid, nid, mes]
    );
    res.json({
      mes,
      ingresos_brutos:    parseFloat(totales.ingresos_brutos),
      comisiones_pagadas: parseFloat(totales.comisiones_pagadas),
      saldo_neto_empresa: parseFloat(totales.ingresos_brutos) - parseFloat(totales.comisiones_pagadas),
      citas_totales:      totales.citas_totales,
      propinas_totales:   parseFloat(totales.propinas_totales),
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// PUT depósito de una cita
app.put('/api/citas/:id/deposito', auth(), async (req, res) => {
  try {
    const { pagado, monto, metodo } = req.body;
    const pag = pagado ? 1 : 0;
    // Si se marca como pagado, también se promueve de 'pendiente_deposito' a 'agendada'
    await pool.query(
      `UPDATE citas
       SET deposito_pagado=?,
           deposito_requerido = COALESCE(?, deposito_requerido),
           deposito_metodo = COALESCE(?, deposito_metodo),
           deposito_fecha = IF(?=1, NOW(), NULL),
           estado = IF(?=1 AND estado='pendiente_deposito', 'agendada', estado)
       WHERE id=? AND negocio_id=?`,
      [pag, monto || null, metodo || null, pag, pag, req.params.id, req.user.negocio_id]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ─── IA: extracción de datos desde fotos (drag & drop) ───
const aiVision = require('./services/aiVision');

app.post('/api/ai/extraer-imagen', auth(), async (req, res) => {
  const { tipo, imagen_base64, media_type } = req.body;
  if (!imagen_base64 || !media_type) return res.status(400).json({ error: 'imagen_base64 y media_type requeridos' });
  if (!['pedido', 'reporte'].includes(tipo)) return res.status(400).json({ error: 'tipo debe ser "pedido" o "reporte"' });
  try {
    const datos = await aiVision.extraerImagen({ tipo, imagenBase64: imagen_base64, mediaType: media_type });
    res.json({ ok: true, datos });
  } catch (e) {
    const status = e.code === 'AI_NOT_CONFIGURED' ? 503 : 500;
    res.status(status).json({ error: e.message });
  }
});

// ─── WHATSAPP (Meta Cloud API) ───
const whatsapp = require('./services/whatsapp');

// Estado de configuración (sin exponer secretos) — para mostrar un badge en el UI
app.get('/api/whatsapp/status', auth(), (req, res) => {
  res.json({ configurado: whatsapp.isConfigured() });
});

// Envía confirmación de una cita recién creada (usada por POST /api/citas)
async function enviarConfirmacionCita(citaId, negocioId) {
  const [[cita]] = await pool.query(
    `SELECT c.*, cl.telefono AS cliente_telefono
     FROM citas c LEFT JOIN clientes cl ON c.cliente_id = cl.id
     WHERE c.id=? AND c.negocio_id=?`,
    [citaId, negocioId]
  );
  if (!cita || !cita.cliente_telefono) return;
  const resultado = await whatsapp.notificarConfirmacionCita(cita);
  if (resultado.skipped) return;
  await pool.query(
    `INSERT INTO whatsapp_mensajes (negocio_id, telefono, direccion, tipo, contenido, wa_message_id, estado)
     VALUES (?, ?, 'saliente', 'confirmacion_cita', ?, ?, 'enviado')`,
    [negocioId, cita.cliente_telefono, `Confirmación cita #${cita.id}`, resultado.messages?.[0]?.id || null]
  );
}

// Recordatorios automáticos 24h antes — corre una vez al día (~9:00am hora del servidor)
let _ultimoRunRecordatorios = null;
async function correrRecordatoriosDelDia() {
  const hoyKey = new Date().toISOString().slice(0, 10);
  if (_ultimoRunRecordatorios === hoyKey) return;
  const horaActual = new Date().getHours();
  if (horaActual < 9) return; // esperar a que sea de mañana
  _ultimoRunRecordatorios = hoyKey;

  if (!whatsapp.isConfigured()) return;
  try {
    const [citas] = await pool.query(
      `SELECT c.*, cl.telefono AS cliente_telefono
       FROM citas c LEFT JOIN clientes cl ON c.cliente_id = cl.id
       WHERE c.fecha = CURDATE() + INTERVAL 1 DAY
         AND c.estado NOT IN ('cancelada','no_asistio','completada')
         AND cl.telefono IS NOT NULL`
    );
    // Evitar reenvíos: consultar qué citas ya tienen recordatorio enviado en los últimos 2 días
    const [yaEnviados] = await pool.query(
      `SELECT contenido FROM whatsapp_mensajes
       WHERE tipo='recordatorio_cita' AND creado_en >= CURDATE() - INTERVAL 2 DAY`
    );
    const enviadosSet = new Set(yaEnviados.map(r => r.contenido));
    for (const cita of citas) {
      const marca = `Recordatorio cita #${cita.id}`;
      if (enviadosSet.has(marca)) continue;
      try {
        const resultado = await whatsapp.notificarRecordatorioCita(cita);
        if (resultado.skipped) continue;
        await pool.query(
          `INSERT INTO whatsapp_mensajes (negocio_id, telefono, direccion, tipo, contenido, wa_message_id, estado)
           VALUES (?, ?, 'saliente', 'recordatorio_cita', ?, ?, 'enviado')`,
          [cita.negocio_id, cita.cliente_telefono, marca, resultado.messages?.[0]?.id || null]
        );
      } catch (e) { console.error(`Error recordatorio cita ${cita.id}:`, e.message); }
    }
  } catch (e) { console.error('Error en recordatorios diarios:', e.message); }
}
setInterval(correrRecordatoriosDelDia, 30 * 60 * 1000); // revisa cada 30 min

// Verificación del webhook (Meta llama a este endpoint al configurar el webhook)
app.get('/api/whatsapp/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];
  if (mode === 'subscribe' && token === process.env.WHATSAPP_VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }
  res.sendStatus(403);
});

// Recepción de mensajes entrantes y actualizaciones de estado (entregado/leído/fallido)
app.post('/api/whatsapp/webhook', async (req, res) => {
  try {
    const entry = req.body?.entry?.[0];
    const change = entry?.changes?.[0]?.value;
    const mensajes = change?.messages;
    const estados = change?.statuses;

    if (mensajes?.length) {
      for (const m of mensajes) {
        await pool.query(
          `INSERT INTO whatsapp_mensajes (negocio_id, telefono, direccion, tipo, contenido, wa_message_id, estado)
           VALUES (NULL, ?, 'entrante', ?, ?, ?, 'recibido')`,
          [m.from, m.type, m.text?.body || JSON.stringify(m), m.id]
        );
      }
    }
    if (estados?.length) {
      for (const s of estados) {
        await pool.query(
          `UPDATE whatsapp_mensajes SET estado=? WHERE wa_message_id=?`,
          [s.status, s.id]
        );
      }
    }
    res.sendStatus(200);
  } catch (e) {
    console.error('Error en webhook WhatsApp:', e);
    res.sendStatus(200); // Meta requiere 200 aunque haya error interno, para no reintentar indefinidamente
  }
});

// Envío manual de recordatorio de cita (botón "Enviar recordatorio")
app.post('/api/citas/:id/whatsapp-recordatorio', auth(), async (req, res) => {
  try {
    const [citas] = await pool.query(
      `SELECT c.*, cl.telefono AS cliente_telefono
       FROM citas c
       LEFT JOIN clientes cl ON c.cliente_id = cl.id
       WHERE c.id=? AND c.negocio_id=?`,
      [req.params.id, req.user.negocio_id]
    );
    if (!citas.length) return res.status(404).json({ error: 'Cita no encontrada' });
    const cita = citas[0];
    if (!cita.cliente_telefono) return res.status(400).json({ error: 'La clienta no tiene teléfono registrado' });

    const resultado = await whatsapp.notificarRecordatorioCita(cita);
    if (resultado.skipped) {
      return res.status(503).json({ error: 'WhatsApp aún no está configurado en el servidor', detalle: resultado.motivo });
    }
    await pool.query(
      `INSERT INTO whatsapp_mensajes (negocio_id, telefono, direccion, tipo, contenido, wa_message_id, estado)
       VALUES (?, ?, 'saliente', 'recordatorio_cita', ?, ?, 'enviado')`,
      [req.user.negocio_id, cita.cliente_telefono, `Recordatorio cita #${cita.id}`, resultado.messages?.[0]?.id || null]
    );
    res.json({ ok: true, resultado });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});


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
  await pool.query('UPDATE clientes SET nombre=?,telefono=?,dias_credito=?,limite_credito=?,notas=? WHERE id=? AND negocio_id=?', [nombre, telefono||'', dias_credito||0, limite_credito||0, notas||'', req.params.id, req.user.negocio_id]);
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
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const [r] = await pool.query('DELETE FROM cuentas WHERE id=? AND negocio_id=?', [req.params.id, nid]);
  if (r.affectedRows === 0) return res.status(404).json({ error: 'Cuenta no encontrada' });
  res.json({ ok: true });
});

app.put('/api/negocios/:id', auth(['admin']), async (req, res) => {
  const { nombre, tipo, telefono, direccion } = req.body;
  await pool.query('UPDATE negocios SET nombre=?,tipo=?,telefono=?,direccion=? WHERE id=?',
    [nombre, tipo, telefono||'', direccion||'', req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/negocios/:id', auth(['admin']), async (req, res) => {
  try {
    await pool.query('UPDATE negocios SET activo=0 WHERE id=?', [req.params.id]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── IMPORTAR CLIENTAS DESDE CSV ───────────────────────────────────────────
// Recibe array de objetos: [{nombre, telefono, tipo_cliente, instagram}]
app.post('/api/clientas/importar', auth(['admin']), async (req, res) => {
  const { negocio_id, clientas } = req.body;
  if (!negocio_id || !Array.isArray(clientas) || !clientas.length)
    return res.status(400).json({ error: 'negocio_id y array clientas requeridos' });
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    let insertadas = 0, omitidas = 0;
    for (const c of clientas) {
      if (!c.nombre || !c.telefono) { omitidas++; continue; }
      const [existing] = await conn.query(
        'SELECT id FROM clientes WHERE negocio_id=? AND telefono=? LIMIT 1',
        [negocio_id, String(c.telefono).trim()]
      );
      if (existing.length) { omitidas++; continue; }
      await conn.query(
        'INSERT INTO clientes (negocio_id,nombre,telefono,tipo_cliente,instagram,como_encontro) VALUES (?,?,?,?,?,?)',
        [negocio_id, c.nombre.trim(), String(c.telefono).trim(),
         c.tipo_cliente||'local', c.instagram||null, c.como_encontro||'importación']
      );
      insertadas++;
    }
    await conn.commit();
    res.json({ ok: true, insertadas, omitidas });
  } catch (e) {
    await conn.rollback();
    res.status(500).json({ error: e.message });
  } finally { conn.release(); }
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
  await pool.query('UPDATE clientes SET activo=0 WHERE id=? AND negocio_id=?', [req.params.id, req.user.negocio_id]);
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
  await pool.query('UPDATE proveedores SET nombre=?,telefono=?,contacto=?,email=?,dias_credito=?,limite_credito=?,productos=?,notas=? WHERE id=? AND negocio_id=?',
    [nombre,telefono||'',contacto||'',email||'',dias_credito||0,limite_credito||0,productos||'',notas||'',req.params.id]);
  res.json({ok:true});
});

app.delete('/api/proveedores/:id', auth(), async (req, res) => {
  await pool.query('UPDATE proveedores SET activo=0 WHERE id=? AND negocio_id=?', [req.params.id, req.user.negocio_id]);
  res.json({ok:true});
});

app.put('/api/cuentas/:id/parcial', auth(), async (req, res) => {
  const { monto_abono, monto_restante } = req.body;
  const nid = req.user.rol === 'admin' ? req.body.negocio_id : req.user.negocio_id;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    // Update original account with remaining amount
    const [r] = await conn.query(
      `UPDATE cuentas SET monto=?, estado='parcial', notas=CONCAT(IFNULL(notas,""), " | Abono: $", ?)
       WHERE id=? AND negocio_id=?`,
      [monto_restante, monto_abono, req.params.id, nid]);
    if (r.affectedRows === 0) { await conn.rollback(); return res.status(404).json({ error: 'Cuenta no encontrada' }); }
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
  await pool.query('UPDATE repartidores SET activo=? WHERE id=? AND negocio_id=?', [req.body.activo, req.params.id, req.user.negocio_id]);
  res.json({ok:true});
});

app.put('/api/pedidos/:id/pago', auth(), async (req, res) => {
  const { pago } = req.body;
  await pool.query('UPDATE pedidos SET pago=? WHERE id=? AND negocio_id=?', [pago, req.params.id, req.user.negocio_id]);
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
  // Admin puede editar cualquier usuario; los demás solo usuarios de su negocio
  const tenantSql = req.user.rol === 'admin' ? '' : ' AND negocio_id=' + Number(req.user.negocio_id);
  if(password) {
    const hash = await bcrypt.hash(password, 10);
    await pool.query('UPDATE usuarios SET nombre=?,email=?,rol=?,password_hash=? WHERE id=?' + tenantSql,
      [nombre, email, rol, hash, req.params.id]);
  } else {
    await pool.query('UPDATE usuarios SET nombre=?,email=?,rol=? WHERE id=?' + tenantSql,
      [nombre, email, rol, req.params.id]);
  }
  res.json({ ok: true });
});

app.delete('/api/usuarios/:id', auth(), async (req, res) => {
  const tenantSql = req.user.rol === 'admin' ? '' : ' AND negocio_id=' + Number(req.user.negocio_id);
  await pool.query('UPDATE usuarios SET activo=0 WHERE id=?' + tenantSql, [req.params.id]);
  res.json({ ok: true });
});

// ===== RUTAS B2C PARA FRUTERÍAS =====
// Prefix: /api/b2c

// Actualizar middleware auth para soportar clientes B2C
function authB2C(roles = []) {
  return async (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Sin token' });
    try {
      const decoded = jwt.verify(token, JWT_SECRET);

      // Soportar tanto usuarios admin como clientes B2C
      let user;
      if (decoded.role === 'cliente_b2c') {
        const [clientes] = await pool.query(
          'SELECT * FROM clientes_b2c WHERE id = ? AND activo=1',
          [decoded.userId]
        );
        user = clientes[0];
      } else {
        // Usuarios existentes (admin, cliente)
        const [users] = await pool.query(
          'SELECT * FROM usuarios WHERE id = ? AND activo=1',
          [decoded.userId]
        );
        user = users[0];
      }

      if (!user) return res.status(401).json({ error: 'Usuario inválido' });

      // Verificar roles
      const userRole = decoded.role === 'cliente_b2c' ? 'cliente_b2c' : decoded.rol;
      if (roles.length && !roles.includes(userRole)) {
        return res.status(403).json({ error: 'Sin permiso' });
      }

      req.user = { ...user, role: userRole };
      next();
    } catch (e) {
      console.error('Error en authB2C:', e);
      res.status(401).json({ error: 'Token inválido' });
    }
  };
}

// Registro de cliente B2C
app.post('/api/b2c/register', async (req, res) => {
  try {
    const { negocio_id, nombre, email, password, telefono, direccion } = req.body;

    if (!negocio_id || !nombre || !email || !password) {
      return res.status(400).json({ error: 'Faltan campos requeridos' });
    }

    // Verificar que el negocio existe
    const [negocios] = await pool.query('SELECT id FROM negocios WHERE id=?', [negocio_id]);
    if (!negocios.length) return res.status(404).json({ error: 'Negocio no encontrado' });

    // Verificar que el email no existe
    const [existentes] = await pool.query(
      'SELECT id FROM clientes_b2c WHERE email=? AND negocio_id=?',
      [email, negocio_id]
    );
    if (existentes.length) return res.status(400).json({ error: 'El email ya está registrado' });

    // Hash password
    const password_hash = await bcrypt.hash(password, 10);

    // Crear cliente
    const [r] = await pool.query(
      'INSERT INTO clientes_b2c (negocio_id, nombre, email, password_hash, telefono, direccion) VALUES (?,?,?,?,?,?)',
      [negocio_id, nombre, email, password_hash, telefono || null, direccion || null]
    );

    // Generar token
    const token = jwt.sign(
      { userId: r.insertId, role: 'cliente_b2c', negocio_id },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    const [clientes] = await pool.query('SELECT id, nombre, email, negocio_id FROM clientes_b2c WHERE id=?', [r.insertId]);

    res.json({
      token,
      cliente: clientes[0],
      mensaje: 'Registro exitoso'
    });
  } catch (e) {
    console.error('Error en registro B2C:', e);
    res.status(500).json({ error: e.message });
  }
});

// Login de cliente B2C
app.post('/api/b2c/login', async (req, res) => {
  try {
    const { email, password, negocio_id } = req.body;

    if (!email || !password || !negocio_id) {
      return res.status(400).json({ error: 'Faltan campos requeridos' });
    }

    const [clientes] = await pool.query(
      'SELECT * FROM clientes_b2c WHERE email=? AND negocio_id=? AND activo=1',
      [email, negocio_id]
    );

    if (!clientes.length) return res.status(401).json({ error: 'Credenciales incorrectas' });

    const cliente = clientes[0];
    const ok = await bcrypt.compare(password, cliente.password_hash);
    if (!ok) return res.status(401).json({ error: 'Credenciales incorrectas' });

    const token = jwt.sign(
      { userId: cliente.id, role: 'cliente_b2c', negocio_id },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    const { password_hash, ...clienteSinPass } = cliente;

    res.json({
      token,
      cliente: clienteSinPass
    });
  } catch (e) {
    console.error('Error en login B2C:', e);
    res.status(500).json({ error: e.message });
  }
});

// Catálogo de productos (público, no requiere auth)
app.get('/api/b2c/productos', async (req, res) => {
  try {
    const { negocio_id, categoria, buscar } = req.query;

    if (!negocio_id) {
      return res.status(400).json({ error: 'negocio_id es requerido' });
    }

    let query = `
      SELECT
        id,
        nombre,
        descripcion,
        precio_venta,
        unidad,
        stock_actual,
        imagen,
        categoria_fruta,
        categoria_verdura,
        merma_pct
      FROM productos
      WHERE negocio_id=? AND activo=1 AND stock_actual>0
    `;
    const params = [negocio_id];

    if (categoria) {
      query += ' AND (categoria_fruta=? OR categoria_verdura=?)';
      params.push(categoria, categoria);
    }

    if (buscar) {
      query += ' AND nombre LIKE ?';
      params.push(`%${buscar}%`);
    }

    query += ' ORDER BY nombre ASC';

    const [productos] = await pool.query(query, params);
    res.json(productos);
  } catch (e) {
    console.error('Error en productos B2C:', e);
    res.status(500).json({ error: e.message });
  }
});

// Obtener carrito activo del cliente
app.get('/api/b2c/carrito', authB2C(['cliente_b2c', 'admin']), async (req, res) => {
  try {
    const cliente_id = req.user.role === 'cliente_b2c' ? req.user.id : null;
    const negocio_id = req.user.negocio_id || req.user.negocio_id;

    let query = `
      SELECT
        ci.id,
        ci.producto_id,
        p.nombre,
        p.descripcion,
        p.imagen,
        p.unidad,
        ci.cantidad,
        ci.precio_unitario,
        ci.subtotal
      FROM carrito_items ci
      JOIN carritos_compras c ON ci.carrito_id = c.id
      JOIN productos p ON ci.producto_id = p.id
      WHERE c.activo=1 AND c.negocio_id=?
    `;
    const params = [negocio_id];

    if (cliente_id) {
      query += ' AND c.cliente_id=?';
      params.push(cliente_id);
    }

    const [items] = await pool.query(query, params);

    const total = items.reduce((sum, item) => sum + parseFloat(item.subtotal), 0);

    res.json({ items, total });
  } catch (e) {
    console.error('Error en carrito obtener:', e);
    res.status(500).json({ error: e.message });
  }
});

// Agregar item al carrito
app.post('/api/b2c/carrito/items', authB2C(['cliente_b2c']), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { producto_id, cantidad } = req.body;
    const cliente_id = req.user.id;
    const negocio_id = req.user.negocio_id;

    if (!producto_id || !cantidad || cantidad <= 0) {
      return res.status(400).json({ error: 'producto_id y cantidad son requeridos' });
    }

    await conn.beginTransaction();

    // Obtener producto
    const [productos] = await conn.query(
      'SELECT id, nombre, precio_venta, stock_actual FROM productos WHERE id=? AND negocio_id=? AND activo=1',
      [producto_id, negocio_id]
    );

    if (!productos.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Producto no encontrado' });
    }

    const producto = productos[0];

    // Verificar stock
    if (parseFloat(producto.stock_actual) < parseFloat(cantidad)) {
      await conn.rollback();
      return res.status(400).json({ error: 'Stock insuficiente' });
    }

    // Buscar o crear carrito activo
    let [carritos] = await conn.query(
      'SELECT id FROM carritos_compras WHERE cliente_id=? AND activo=1',
      [cliente_id]
    );

    let carrito_id;
    if (!carritos.length) {
      const [r] = await conn.query(
        'INSERT INTO carritos_compras (negocio_id, cliente_id) VALUES (?,?)',
        [negocio_id, cliente_id]
      );
      carrito_id = r.insertId;
    } else {
      carrito_id = carritos[0].id;
    }

    // Verificar si el producto ya está en el carrito
    const [existentes] = await conn.query(
      'SELECT id, cantidad FROM carrito_items WHERE carrito_id=? AND producto_id=?',
      [carrito_id, producto_id]
    );

    if (existentes.length) {
      // Actualizar cantidad
      const nuevaCantidad = parseFloat(existentes[0].cantidad) + parseFloat(cantidad);
      await conn.query(
        'UPDATE carrito_items SET cantidad=? WHERE id=?',
        [nuevaCantidad, existentes[0].id]
      );
    } else {
      // Agregar nuevo item
      await conn.query(
        'INSERT INTO carrito_items (carrito_id, producto_id, cantidad, precio_unitario) VALUES (?,?,?,?)',
        [carrito_id, producto_id, cantidad, producto.precio_venta]
      );
    }

    await conn.commit();

    // Obtener carrito actualizado
    const [items] = await pool.query(`
      SELECT
        ci.id,
        ci.producto_id,
        p.nombre,
        p.unidad,
        ci.cantidad,
        ci.precio_unitario,
        ci.subtotal
      FROM carrito_items ci
      JOIN carritos_compras c ON ci.carrito_id = c.id
      JOIN productos p ON ci.producto_id = p.id
      WHERE c.id=?
    `, [carrito_id]);

    const total = items.reduce((sum, item) => sum + parseFloat(item.subtotal), 0);

    res.json({ items, total });
  } catch (e) {
    await conn.rollback();
    console.error('Error en carrito agregar:', e);
    res.status(500).json({ error: e.message });
  } finally {
    conn.release();
  }
});

// Eliminar item del carrito
app.delete('/api/b2c/carrito/items/:id', authB2C(['cliente_b2c']), async (req, res) => {
  try {
    const item_id = req.params.id;
    const cliente_id = req.user.id;
    const negocio_id = req.user.negocio_id;

    // Verificar que el item pertenece al carrito del cliente
    const [items] = await pool.query(`
      SELECT ci.id
      FROM carrito_items ci
      JOIN carritos_compras c ON ci.carrito_id = c.id
      WHERE ci.id=? AND c.cliente_id=? AND c.negocio_id=? AND c.activo=1
    `, [item_id, cliente_id, negocio_id]);

    if (!items.length) {
      return res.status(404).json({ error: 'Item no encontrado' });
    }

    await pool.query('DELETE FROM carrito_items WHERE id=?', [item_id]);

    res.json({ ok: true });
  } catch (e) {
    console.error('Error en carrito eliminar:', e);
    res.status(500).json({ error: e.message });
  }
});

// Actualizar cantidad de item
app.put('/api/b2c/carrito/items/:id', authB2C(['cliente_b2c']), async (req, res) => {
  try {
    const { cantidad } = req.body;
    const item_id = req.params.id;
    const cliente_id = req.user.id;
    const negocio_id = req.user.negocio_id;

    if (!cantidad || cantidad <= 0) {
      return res.status(400).json({ error: 'Cantidad debe ser mayor a 0' });
    }

    // Verificar que el item pertenece al carrito del cliente
    const [items] = await pool.query(`
      SELECT ci.id, p.stock_actual
      FROM carrito_items ci
      JOIN carritos_compras c ON ci.carrito_id = c.id
      JOIN productos p ON ci.producto_id = p.id
      WHERE ci.id=? AND c.cliente_id=? AND c.negocio_id=? AND c.activo=1
    `, [item_id, cliente_id, negocio_id]);

    if (!items.length) {
      return res.status(404).json({ error: 'Item no encontrado' });
    }

    if (parseFloat(items[0].stock_actual) < parseFloat(cantidad)) {
      return res.status(400).json({ error: 'Stock insuficiente' });
    }

    await pool.query('UPDATE carrito_items SET cantidad=? WHERE id=?', [cantidad, item_id]);

    res.json({ ok: true });
  } catch (e) {
    console.error('Error en carrito actualizar:', e);
    res.status(500).json({ error: e.message });
  }
});

// Checkout: Convertir carrito en pedido
app.post('/api/b2c/checkout', authB2C(['cliente_b2c']), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    const { direccion_entrega, notas } = req.body;
    const cliente_id = req.user.id;
    const negocio_id = req.user.negocio_id;

    await conn.beginTransaction();

    // Obtener carrito activo
    const [carritos] = await conn.query(
      'SELECT id FROM carritos_compras WHERE cliente_id=? AND activo=1',
      [cliente_id]
    );

    if (!carritos.length) {
      await conn.rollback();
      return res.status(400).json({ error: 'No hay carrito activo' });
    }

    const carrito_id = carritos[0].id;

    // Obtener items del carrito
    const [items] = await conn.query(`
      SELECT
        ci.id,
        ci.producto_id,
        ci.cantidad,
        ci.precio_unitario,
        ci.subtotal,
        p.nombre,
        p.unidad,
        p.stock_actual
      FROM carrito_items ci
      JOIN productos p ON ci.producto_id = p.id
      WHERE ci.carrito_id=?
    `, [carrito_id]);

    if (!items.length) {
      await conn.rollback();
      return res.status(400).json({ error: 'El carrito está vacío' });
    }

    // VALIDAR STOCK DISPONIBLE
    for (const item of items) {
      if (parseFloat(item.stock_actual) < parseFloat(item.cantidad)) {
        await conn.rollback();
        return res.status(400).json({
          error: `Stock insuficiente para ${item.nombre}. Disponible: ${item.stock_actual} ${item.unidad || 'kg'}, Solicitado: ${item.cantidad} ${item.unidad || 'kg'}`
        });
      }
    }

    // Calcular total
    const total = items.reduce((sum, item) => sum + parseFloat(item.subtotal), 0);

    // Crear pedido
    const [pedidos] = await conn.query(`
      INSERT INTO pedidos (
        negocio_id, cliente_b2c_id, tipo_pedido, estado, pago, total, notas, fecha
      ) VALUES (?, ?, 'b2c', 'nuevo', 'contado', ?, ?, CURDATE())
    `, [negocio_id, cliente_id, total, notas || 'Pedido B2C']);

    const pedido_id = pedidos.insertId;

    // Migrar items a pedido_items
    for (const item of items) {
      await conn.query(`
        INSERT INTO pedido_items (pedido_id, producto_nombre, cantidad, unidad, precio_unitario, tipo_unidad)
        VALUES (?, ?, ?, ?, ?, ?)
      `, [pedido_id, item.nombre, item.cantidad, item.unidad, item.precio_unitario, item.unidad]);

      // Actualizar stock
      await conn.query(
        'UPDATE productos SET stock_actual=stock_actual-? WHERE id=?',
        [item.cantidad, item.producto_id]
      );
    }

    // Actualizar pedido con cliente_b2c_id
    await conn.query(
      'UPDATE pedidos SET cliente_b2c_id=? WHERE id=?',
      [cliente_id, pedido_id]
    );

    // Desactivar carrito
    await conn.query(
      'UPDATE carritos_compras SET activo=0 WHERE id=?',
      [carrito_id]
    );

    await conn.commit();

    res.json({
      pedido_id,
      mensaje: 'Pedido creado exitosamente',
      total
    });
  } catch (e) {
    await conn.rollback();
    console.error('Error en checkout:', e);
    res.status(500).json({ error: e.message });
  } finally {
    conn.release();
  }
});

// Historial de pedidos del cliente B2C
app.get('/api/b2c/pedidos', authB2C(['cliente_b2c']), async (req, res) => {
  try {
    const cliente_id = req.user.id;
    const negocio_id = req.user.negocio_id;

    const [pedidos] = await pool.query(`
      SELECT
        p.id,
        p.fecha,
        p.estado,
        p.total,
        p.pago,
        p.notas
      FROM pedidos p
      WHERE p.cliente_b2c_id=? AND p.negocio_id=? AND p.tipo_pedido='b2c'
      ORDER BY p.fecha DESC
    `, [cliente_id, negocio_id]);

    res.json(pedidos);
  } catch (e) {
    console.error('Error en pedidos B2C:', e);
    res.status(500).json({ error: e.message });
  }
});

// Detalle de pedido específico
app.get('/api/b2c/pedidos/:id', authB2C(['cliente_b2c']), async (req, res) => {
  try {
    const pedido_id = req.params.id;
    const cliente_id = req.user.id;

    // Obtener pedido
    const [pedidos] = await pool.query(`
      SELECT
        p.id,
        p.fecha_pedido,
        p.estado,
        p.total,
        p.metodo_pago,
        p.notas
      FROM pedidos p
      WHERE p.id=? AND p.cliente_b2c_id=? AND p.tipo_pedido='b2c'
    `, [pedido_id, cliente_id]);

    if (!pedidos.length) {
      return res.status(404).json({ error: 'Pedido no encontrado' });
    }

    // Obtener items del pedido
    const [items] = await pool.query(`
      SELECT
        pi.id,
        pi.producto_id,
        p.nombre,
        pi.cantidad,
        pi.precio_unitario,
        pi.tipo_unidad,
        (pi.cantidad * pi.precio_unitario) as subtotal
      FROM pedido_items pi
      JOIN productos p ON pi.producto_id = p.id
      WHERE pi.pedido_id=?
    `, [pedido_id]);

    res.json({
      pedido: pedidos[0],
      items
    });
  } catch (e) {
    console.error('Error en detalle pedido B2C:', e);
    res.status(500).json({ error: e.message });
  }
});
