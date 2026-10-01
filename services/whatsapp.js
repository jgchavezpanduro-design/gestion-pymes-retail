// Servicio de integración con WhatsApp Cloud API (Meta for Developers)
// Documentación: https://developers.facebook.com/docs/whatsapp/cloud-api
//
// Variables de entorno requeridas (ver .env.example):
//   WHATSAPP_TOKEN              — access token permanente del System User
//   WHATSAPP_PHONE_NUMBER_ID    — ID del número de WhatsApp Business verificado
//   WHATSAPP_VERIFY_TOKEN       — token propio para validar el webhook (lo defines tú)
//   WHATSAPP_API_VERSION        — versión de la Graph API (default v21.0)
//
// Mientras estas variables no estén configuradas, las funciones de envío
// devuelven { skipped: true } sin lanzar error — así el resto del sistema
// sigue funcionando normalmente hasta que actives la integración.

const GRAPH_VERSION = process.env.WHATSAPP_API_VERSION || 'v21.0';

function isConfigured() {
  return Boolean(process.env.WHATSAPP_TOKEN && process.env.WHATSAPP_PHONE_NUMBER_ID);
}

function graphUrl(path) {
  return `https://graph.facebook.com/${GRAPH_VERSION}/${process.env.WHATSAPP_PHONE_NUMBER_ID}${path}`;
}

// Normaliza un teléfono mexicano a formato E.164 (sin '+', como lo pide la API)
function normalizarTelefono(telefono) {
  if (!telefono) return null;
  let limpio = String(telefono).replace(/[^\d]/g, '');
  if (limpio.length === 10) limpio = '521' + limpio; // MX celular: 52 + 1 + 10 dígitos
  else if (limpio.length === 12 && limpio.startsWith('52') && limpio[2] !== '1') limpio = '521' + limpio.slice(2);
  return limpio;
}

// Envía un mensaje de texto libre (solo funciona dentro de ventana de 24h
// tras la última respuesta del cliente; fuera de esa ventana usa una plantilla).
async function enviarTexto(telefono, mensaje) {
  if (!isConfigured()) return { skipped: true, motivo: 'WhatsApp no configurado' };
  const to = normalizarTelefono(telefono);
  if (!to) return { skipped: true, motivo: 'Teléfono inválido' };

  const r = await fetch(graphUrl('/messages'), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.WHATSAPP_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to,
      type: 'text',
      text: { body: mensaje },
    }),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data?.error?.message || 'Error al enviar WhatsApp');
  return data;
}

// Envía un mensaje usando una plantilla pre-aprobada por Meta (requerido para
// iniciar conversación fuera de la ventana de 24h, p.ej. recordatorios).
// `nombrePlantilla` debe existir y estar aprobada en WhatsApp Manager.
async function enviarPlantilla(telefono, nombrePlantilla, parametros = [], idioma = 'es_MX') {
  if (!isConfigured()) return { skipped: true, motivo: 'WhatsApp no configurado' };
  const to = normalizarTelefono(telefono);
  if (!to) return { skipped: true, motivo: 'Teléfono inválido' };

  const body = {
    messaging_product: 'whatsapp',
    to,
    type: 'template',
    template: {
      name: nombrePlantilla,
      language: { code: idioma },
    },
  };
  if (parametros.length) {
    body.template.components = [{
      type: 'body',
      parameters: parametros.map(texto => ({ type: 'text', text: String(texto) })),
    }];
  }

  const r = await fetch(graphUrl('/messages'), {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.WHATSAPP_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data?.error?.message || 'Error al enviar plantilla WhatsApp');
  return data;
}

// Mensajes de negocio listos para usar en los flujos de citas
async function notificarConfirmacionCita(cita) {
  const fecha = (cita.fecha || '').slice(0, 10).split('-').reverse().join('/');
  const hora = String(cita.hora_inicio || '').slice(0, 5);
  const mensaje = `¡Hola ${cita.cliente_nombre}! ✨ Tu cita en Mystic Nails está confirmada:\n📅 ${fecha} a las ${hora}\n💅 ${cita.servicio_nombre || ''}\n\nTe esperamos. Si necesitas reagendar, responde este mensaje.`;
  return enviarTexto(cita.cliente_telefono, mensaje);
}

async function notificarRecordatorioCita(cita) {
  const hora = String(cita.hora_inicio || '').slice(0, 5);
  const mensaje = `Hola ${cita.cliente_nombre} 💅 Te recordamos tu cita mañana a las ${hora} en Mystic Nails (${cita.servicio_nombre || ''}). ¡Te esperamos!`;
  return enviarTexto(cita.cliente_telefono, mensaje);
}

module.exports = {
  isConfigured,
  normalizarTelefono,
  enviarTexto,
  enviarPlantilla,
  notificarConfirmacionCita,
  notificarRecordatorioCita,
};
