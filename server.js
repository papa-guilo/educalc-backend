const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const xlsx = require('xlsx');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json({ limit: '25mb' }));

// Conexión PostgreSQL
const pool = new Pool({
  user: process.env.DB_USER || 'postgres',
  host: process.env.DB_HOST || 'localhost',
  database: process.env.DB_NAME || 'educalc_pro_cetis91',
  password: process.env.DB_PASSWORD ,
  port: Number(process.env.DB_PORT) || 5432,
});

// Transporte de correo (Gmail / Nodemailer)
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

function normalizarTexto(txt) {
  return String(txt || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function verificarTitularidadCorreoAlumno(correo, nombreIngresado) {
  const usuarioParte = correo.split('@')[0];
  const segmentos = usuarioParte.split('.');
  if (segmentos.length < 2) return false;

  const claveNominal = segmentos[1].toLowerCase().replace(/[^a-z]/g, '');
  const palabras = normalizarTexto(nombreIngresado)
    .replace(/[^a-z\s]/g, '')
    .split(' ')
    .filter(Boolean);

  if (palabras.length < 2 || claveNominal.length < 5) return false;

  const nombre1 = palabras[0];
  const apellidos = palabras.slice(1);
  if (!claveNominal.startsWith(nombre1.slice(0, 4))) return false;

  const resto = claveNominal.slice(nombre1.length);
  if (resto.length === 0) return true;

  for (const ap of apellidos) {
    if (resto.includes(ap.slice(0, 2))) return true;
  }
  return false;
}

// ============================================================================
// 1. LOGIN UNIFICADO CON BIFURCACIÓN EXPLÍCITA POR ROL (DOCENTE / ESTUDIANTE)
// ============================================================================
app.post('/api/portal/login', async (req, res) => {
  try {
    const { rol, email, password } = req.body;
    const correoLimpio = String(email || '').trim().toLowerCase();
    const passLimpia = String(password || '').trim();

    if (!correoLimpio.endsWith('@cetis91.edu.mx')) {
      return res.status(400).json({ error: 'Dominio institucional requerido: @cetis91.edu.mx' });
    }

    const esFlujoDocente = rol ? rol === 'docente' : correoLimpio.startsWith('docente');

    // ---------------- FLUJO DOCENTE ----------------
    if (esFlujoDocente) {
      const docRes = await pool.query(
        'SELECT * FROM docentes WHERE LOWER(TRIM(email)) = $1 LIMIT 1',
        [correoLimpio]
      );

      if (docRes.rows.length === 0) {
        return res.status(404).json({ error: 'No existe ningún docente registrado con ese correo institucional.' });
      }

      const docente = docRes.rows[0];
      const codigoAdmin = String(
        docente.codigo_verificacion || docente.codigo_acceso || docente.codigo || ''
      ).trim();

      if (docente.debe_cambiar_password) {
        if (!codigoAdmin || codigoAdmin !== passLimpia) {
          return res.status(401).json({
            error: 'El código de verificación de 4 dígitos no coincide con el generado en el panel del Administrador.',
          });
        }
      } else {
        const hashGuardado = docente.password_hash || docente.password || '';
        let valida = false;
        if (hashGuardado.startsWith('$2')) {
          valida = await bcrypt.compare(passLimpia, hashGuardado);
        } else {
          valida = String(hashGuardado).trim() === passLimpia;
        }

        if (!valida) {
          return res.status(401).json({
            error: 'Contraseña personal incorrecta. (Esta cuenta ya fue activada anteriormente).',
          });
        }
      }

      const { password_hash, ...docenteSeguro } = docente;
      return res.json({
        tipo: 'docente',
        usuario: docenteSeguro,
      });
    }

    // ---------------- FLUJO ESTUDIANTE ----------------
    const regexAlumno = /^\d{4}[a-z]{2,8}\.[a-z0-9._-]+@cetis91\.edu\.mx$/;
    if (!regexAlumno.test(correoLimpio)) {
      return res.status(400).json({
        error: 'Formato de correo estudiantil inválido (ej. 2427pro.andreeoromu@cetis91.edu.mx).',
      });
    }

    const evalRes = await pool.query(
      `SELECT e.id AS evaluacion_id, e.parcial, e.criterios_json AS criterios,
              m.nombre AS materia, g.semestre, g.letra, g.especialidad,
              d.nombre_completo AS docente
       FROM evaluaciones_parciales e
       JOIN materias m ON m.id = e.materia_id
       JOIN grupos g ON g.id = m.grupo_id
       JOIN docentes d ON d.id = m.docente_id
       WHERE e.estado = 'publicado' AND TRIM(e.clave_consulta) = $1
       LIMIT 1`,
      [passLimpia]
    );

    if (evalRes.rows.length === 0) {
      return res.status(404).json({
        error: 'El código de 4 dígitos no corresponde a ninguna evaluación publicada por un docente.',
      });
    }

    let esNuevo = false;
    let alumnoRes = await pool.query(
      'SELECT * FROM estudiantes_portal WHERE LOWER(TRIM(email)) = $1 LIMIT 1',
      [correoLimpio]
    );

    if (alumnoRes.rows.length === 0) {
      esNuevo = true;
      alumnoRes = await pool.query(
        'INSERT INTO estudiantes_portal (email) VALUES ($1) RETURNING *',
        [correoLimpio]
      );

      if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
        transporter.sendMail({
          from: `"EduCalc Pro · CETis 91" <${process.env.EMAIL_USER}>`,
          to: correoLimpio,
          subject: 'Bienvenido(a) a EduCalc Pro · Consulta Estudiantil CETis 91',
          text: `Hola,\n\nGracias por usar EduCalc Pro para tus consultas rápidas en el CETis 91. Tu correo ${correoLimpio} ha quedado vinculado para proteger la privacidad de tus calificaciones.`,
        }).catch(() => {});
      }
    }

    return res.json({
      tipo: 'alumno',
      esNuevo,
      usuario: alumnoRes.rows[0],
      evaluacionInfo: evalRes.rows[0],
    });
  } catch (err) {
    console.error('Error en /api/portal/login:', err);
    return res.status(500).json({ error: 'Error interno en el servidor: ' + err.message });
  }
});

// ============================================================================
// 2. ACTIVACIÓN DE CONTRASEÑA PERSONAL DEL DOCENTE
// ============================================================================
app.post('/api/portal/docente/activar', async (req, res) => {
  try {
    const { email, codigo, nuevaPassword } = req.body;
    const correoLimpio = String(email || '').trim().toLowerCase();
    const codigoLimpio = String(codigo || '').trim();

    const docRes = await pool.query(
      'SELECT * FROM docentes WHERE LOWER(TRIM(email)) = $1 LIMIT 1',
      [correoLimpio]
    );
    if (docRes.rows.length === 0) {
      return res.status(404).json({ error: 'Docente no encontrado.' });
    }

    const docente = docRes.rows[0];
    const codigoGuardado = String(
      docente.codigo_verificacion || docente.codigo_acceso || docente.codigo || ''
    ).trim();

    if (codigoGuardado !== codigoLimpio) {
      return res.status(401).json({ error: 'El código de verificación no coincide.' });
    }

    const hash = await bcrypt.hash(String(nuevaPassword).trim(), 10);
    const updRes = await pool.query(
      `UPDATE docentes
       SET password_hash = $1, debe_cambiar_password = FALSE
       WHERE id = $2
       RETURNING id, nombre_completo, email, debe_cambiar_password`,
      [hash, docente.id]
    );

    const matRes = await pool.query(
      `SELECT m.id AS materia_id, m.nombre AS materia, g.semestre, g.letra, g.especialidad
       FROM materias m
       JOIN grupos g ON g.id = m.grupo_id
       WHERE m.docente_id = $1
       ORDER BY g.semestre, g.letra, m.nombre`,
      [docente.id]
    );

    if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
      const listaMateriasTxt = matRes.rows
        .map((m) => `• ${m.semestre}° ${m.letra} (${m.especialidad}): ${m.materia}`)
        .join('\n');

      transporter.sendMail({
        from: `"EduCalc Pro · CETis 91" <${process.env.EMAIL_USER}>`,
        to: correoLimpio,
        subject: 'Activación de Cuenta Docente · EduCalc Pro CETis 91',
        text: `Bienvenido(a) ${docente.nombre_completo}, gracias por usar EduCalc Pro como alternativa de evaluación rápida.\n\nTu contraseña personal ha sido configurada correctamente.\n\nMaterias y grupos asignados:\n${listaMateriasTxt}`,
      }).catch(() => {});
    }

    return res.json({
      usuario: updRes.rows[0],
      materias: matRes.rows,
    });
  } catch (err) {
    console.error('Error en /api/portal/docente/activar:', err);
    return res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 3. MATERIAS Y GRUPOS DEL DOCENTE
// ============================================================================
app.get('/api/portal/docente/:docenteId/materias', async (req, res) => {
  try {
    const { docenteId } = req.params;
    const result = await pool.query(
      `SELECT m.id AS materia_id, m.nombre AS materia, g.semestre, g.letra, g.especialidad
       FROM materias m
       JOIN grupos g ON g.id = m.grupo_id
       WHERE m.docente_id = $1
       ORDER BY g.semestre, g.letra, m.nombre`,
      [docenteId]
    );
    return res.json(result.rows);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 4. OBTENER Y GUARDAR / PUBLICAR EVALUACIÓN POR PARCIAL
// ============================================================================
app.get('/api/portal/evaluacion/:materiaId/:parcial', async (req, res) => {
  try {
    const { materiaId, parcial } = req.params;
    const evRes = await pool.query(
      'SELECT * FROM evaluaciones_parciales WHERE materia_id = $1 AND parcial = $2 LIMIT 1',
      [materiaId, parcial]
    );

    if (evRes.rows.length === 0) {
      return res.json({ existe: false });
    }

    const evaluacion = evRes.rows[0];
    const regRes = await pool.query(
      'SELECT * FROM calificaciones_alumnos WHERE evaluacion_id = $1 ORDER BY id ASC',
      [evaluacion.id]
    );
    const consRes = await pool.query(
      'SELECT * FROM historial_consultas_alumnos WHERE evaluacion_id = $1 ORDER BY fecha_consulta DESC',
      [evaluacion.id]
    );

    return res.json({
      existe: true,
      evaluacion,
      registros: regRes.rows,
      consultas: consRes.rows,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/portal/evaluacion/guardar', async (req, res) => {
  const client = await pool.connect();
  try {
    const { materiaId, parcial, criterios, registros, publicar } = req.body;
    await client.query('BEGIN');

    const prevRes = await client.query(
      'SELECT * FROM evaluaciones_parciales WHERE materia_id = $1 AND parcial = $2 LIMIT 1',
      [materiaId, parcial]
    );

    let evaluacionId;
    let claveConsulta = prevRes.rows[0]?.clave_consulta || null;
    const estadoNuevo = publicar ? 'publicado' : (prevRes.rows[0]?.estado || 'borrador');

    if (publicar && !claveConsulta) {
      claveConsulta = String(Math.floor(1000 + Math.random() * 9000));
    }

    if (prevRes.rows.length === 0) {
      const insEv = await client.query(
        `INSERT INTO evaluaciones_parciales (materia_id, parcial, criterios_json, estado, clave_consulta)
         VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING id`,
        [materiaId, parcial, JSON.stringify(criterios), estadoNuevo, claveConsulta]
      );
      evaluacionId = insEv.rows[0].id;
    } else {
      evaluacionId = prevRes.rows[0].id;
      await client.query(
        `UPDATE evaluaciones_parciales
         SET criterios_json = $1::jsonb, estado = $2, clave_consulta = $3
         WHERE id = $4`,
        [JSON.stringify(criterios), estadoNuevo, claveConsulta, evaluacionId]
      );
    }

    await client.query('DELETE FROM calificaciones_alumnos WHERE evaluacion_id = $1', [evaluacionId]);

    for (const r of registros) {
      await client.query(
        `INSERT INTO calificaciones_alumnos
         (evaluacion_id, nombre_alumno, notas_json, promedio_exacto, calificacion_final, estado_academico)
         VALUES ($1, $2, $3::jsonb, $4, $5, $6)`,
        [
          evaluacionId,
          r.nombre_alumno,
          JSON.stringify(r.notas),
          r.promedio_exacto,
          r.calificacion_final,
          r.estado_academico,
        ]
      );
    }

    await client.query('COMMIT');
    return res.json({
      evaluacion_id: evaluacionId,
      estado: estadoNuevo,
      clave_consulta: claveConsulta,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// ============================================================================
// 5. CONSULTA PRIVADA INDIVIDUAL DEL ALUMNO
// ============================================================================
app.post('/api/portal/alumno/consultar-nota', async (req, res) => {
  try {
    const { evaluacionId, correoAlumno, nombreIngresado } = req.body;
    const correoLimpio = String(correoAlumno || '').trim().toLowerCase();

    if (!verificarTitularidadCorreoAlumno(correoLimpio, nombreIngresado)) {
      return res.status(403).json({
        error: 'El nombre ingresado no coincide con el titular registrado en tu correo institucional @cetis91.edu.mx.',
      });
    }

    const regRes = await pool.query(
      'SELECT * FROM calificaciones_alumnos WHERE evaluacion_id = $1',
      [evaluacionId]
    );

    const objetivoNorm = normalizarTexto(nombreIngresado);
    const alumnoEncontrado = regRes.rows.find(
      (r) => normalizarTexto(r.nombre_alumno) === objetivoNorm
    );

    if (!alumnoEncontrado) {
      return res.status(404).json({
        error: 'No se encontró tu nombre en la lista de este grupo. Verifica que esté escrito igual que en la lista del profesor.',
      });
    }

    await pool.query(
      `INSERT INTO historial_consultas_alumnos (evaluacion_id, correo_alumno, nombre_alumno)
       VALUES ($1, $2, $3)`,
      [evaluacionId, correoLimpio, alumnoEncontrado.nombre_alumno]
    );

    return res.json({
      resultado: {
        nombre_alumno: alumnoEncontrado.nombre_alumno,
        notas: alumnoEncontrado.notas_json,
        promedio_exacto: alumnoEncontrado.promedio_exacto,
        calificacion_final: alumnoEncontrado.calificacion_final,
        estado_academico: alumnoEncontrado.estado_academico,
      },
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// ============================================================================
// 6. IMPORTACIÓN DE EXCEL (.XLSX / .CSV) Y ESCANEO DE LISTA CON IA
// ============================================================================
app.post('/api/portal/importar-excel', (req, res) => {
  try {
    const { archivoBase64 } = req.body;
    const buffer = Buffer.from(archivoBase64, 'base64');
    const workbook = xlsx.read(buffer, { type: 'buffer' });
    const sheet = workbook.Sheets[workbook.SheetNames[0]];
    const rows = xlsx.utils.sheet_to_json(sheet, { defval: '' });

    if (rows.length === 0) {
      return res.status(400).json({ error: 'El archivo Excel está vacío.' });
    }

    const columnas = Object.keys(rows[0]);
    const colNombre =
      columnas.find((c) => /nombre|alumno|estudiante/i.test(c)) || columnas[0];
    const criteriosDetectados = columnas.filter(
      (c) => c !== colNombre && !/^(no\.?|#|promedio|final|calif|estado)/i.test(c.trim())
    );

    const alumnos = rows
      .filter((r) => String(r[colNombre] || '').trim() !== '')
      .map((r) => {
        const notas = {};
        for (const crit of criteriosDetectados) {
          notas[crit] = Number(r[crit]) || 0;
        }
        return {
          nombre: String(r[colNombre]).trim(),
          notas,
        };
      });

    return res.json({ criteriosDetectados, alumnos });
  } catch (err) {
    return res.status(500).json({ error: 'No se pudo procesar el archivo Excel: ' + err.message });
  }
});

app.post('/api/portal/escanear-lista-ia', async (req, res) => {
  try {
    const { imagenBase64, mimeType } = req.body;
    const apiKey = (
      process.env.GEMINI_API_KEY 
    ).trim();

    if (!imagenBase64) {
      return res.status(400).json({ error: 'No se recibió ninguna imagen para analizar.' });
    }

    const response = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                {
                  text: 'Extrae únicamente la lista de nombres completos de los alumnos que aparecen en esta fotografía de lista escolar. Devuelve exclusivamente un arreglo JSON de cadenas de texto sin explicaciones. Ejemplo: ["Juan Perez Lopez", "Maria Garcia Ruiz"]',
                },
                {
                  inline_data: {
                    mime_type: mimeType || 'image/jpeg',
                    data: imagenBase64,
                  },
                },
              ],
            },
          ],
          generationConfig: {
            responseMimeType: 'application/json',
          },
        }),
      }
    );

    const rawResponseText = await response.text();
    let data;
    try {
      data = JSON.parse(rawResponseText);
    } catch (_) {
      return res.status(502).json({
        error: `La API de Gemini devolvió una respuesta no JSON (HTTP ${response.status}).`,
      });
    }

    if (!response.ok) {
      const detalleApi = data?.error?.message || `Error HTTP ${response.status} de Gemini API`;
      return res.status(502).json({ error: `Gemini API respondió con error: ${detalleApi}` });
    }

    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '[]';
    const matchJson = rawText.match(/\[[\s\S]*\]/);
    const limpio = matchJson ? matchJson[0] : '[]';

    let nombres = [];
    try {
      const parsed = JSON.parse(limpio);
      nombres = Array.isArray(parsed) ? parsed.map((n) => String(n).trim()).filter(Boolean) : [];
    } catch (_) {
      return res.status(500).json({
        error: 'La IA no devolvió una lista válida. Asegúrate de que la foto muestre nombres legibles.',
      });
    }

    if (nombres.length === 0) {
      return res.status(400).json({
        error: 'No se detectaron nombres de alumnos en la imagen seleccionada.',
      });
    }

    return res.json({ nombres });
  } catch (err) {
    console.error('Error en /api/portal/escanear-lista-ia:', err);
    return res.status(500).json({ error: 'Error al analizar la imagen con IA: ' + err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor EduCalc Pro CETis 91 activo en http://localhost:${PORT}`);
});