const Anthropic = require('@anthropic-ai/sdk');

function getClient() {
  if (!process.env.ANTHROPIC_API_KEY) return null;
  return new Anthropic();
}

const PEDIDO_SCHEMA = {
  type: 'object',
  properties: {
    cliente: { type: 'string', description: 'Nombre del cliente si aparece en la nota' },
    telefono: { type: 'string' },
    productos: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          nombre: { type: 'string' },
          cantidad: { type: 'number' },
          precio_unitario: { type: 'number' }
        },
        required: ['nombre', 'cantidad']
      }
    },
    notas: { type: 'string', description: 'Cualquier texto adicional relevante de la nota' }
  },
  required: ['productos']
};

const REPORTE_SCHEMA = {
  type: 'object',
  properties: {
    filas: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          fecha: { type: 'string' },
          cliente: { type: 'string' },
          concepto: { type: 'string' },
          monto: { type: 'number' }
        },
        required: ['monto']
      }
    }
  },
  required: ['filas']
};

async function extraerImagen({ tipo, imagenBase64, mediaType }) {
  const client = getClient();
  if (!client) {
    const err = new Error('El servicio de IA no está configurado (falta ANTHROPIC_API_KEY en el servidor).');
    err.code = 'AI_NOT_CONFIGURED';
    throw err;
  }

  const esReporte = tipo === 'reporte';
  const schema = esReporte ? REPORTE_SCHEMA : PEDIDO_SCHEMA;
  const instruccion = esReporte
    ? 'Esta imagen es una captura de un reporte/corte de caja (tipo hoja de cálculo) con filas de ventas o citas. Extrae cada fila visible como un registro con fecha, cliente, concepto (servicio o producto) y monto. Si una columna no está presente, omítela. No inventes datos que no puedas leer.'
    : 'Esta imagen es una nota o ticket manuscrito de un pedido de clientes. Extrae el nombre del cliente (si aparece), teléfono (si aparece), y la lista de productos con su cantidad y precio si están escritos. No inventes datos que no puedas leer con claridad.';

  const response = await client.messages.create({
    model: 'claude-opus-4-8',
    max_tokens: 4096,
    output_config: { format: { type: 'json_schema', schema } },
    messages: [{
      role: 'user',
      content: [
        { type: 'image', source: { type: 'base64', media_type: mediaType, data: imagenBase64 } },
        { type: 'text', text: instruccion }
      ]
    }]
  });

  const textBlock = response.content.find(b => b.type === 'text');
  if (!textBlock) throw new Error('La IA no devolvió datos legibles de la imagen.');
  return JSON.parse(textBlock.text);
}

module.exports = { extraerImagen };
