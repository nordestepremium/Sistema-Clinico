const express = require('express');
const { queryComoClinica } = require('../db');
const { exigirLogin } = require('../middleware/auth');

const router = express.Router();
router.use(exigirLogin); // toda rota abaixo exige login

// Aceita só links http(s) (ou vazio). Evita guardar coisas como "javascript:...".
function limparLinkMeet(valor) {
  const v = String(valor || '').trim().slice(0, 500);
  if (!v) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(v) ? v : 'https://' + v);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.toString() : null;
  } catch { return null; }
}

// Verifica se um CPF já está cadastrado NESTA clínica (independente de qual
// profissional cadastrou) — usado para avisar em tempo real no formulário,
// já que o CPF precisa ser único por clínica. Não revela de quem é o cadastro.
router.get('/verificar-cpf/:cpf', async (req, res) => {
  try {
    const cpfDigits = String(req.params.cpf || '').replace(/\D/g, '');
    if (cpfDigits.length !== 11) return res.status(400).json({ erro: 'CPF inválido.' });
    const result = await queryComoClinica(
      req.clinicaId,
      'SELECT id FROM pacientes WHERE cpf=$1 AND clinica_id=$2 LIMIT 1',
      [cpfDigits, req.clinicaId]
    );
    res.json({ existe: !!result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao verificar CPF.' });
  }
});

// Listar pacientes: cada profissional só vê os que ele mesmo cadastrou.
// Recepção vê todos os pacientes da clínica (para agendar e cadastrar novos).
router.get('/', async (req, res) => {
  try {
    const isRecepcao = req.role === 'recepcao';
    const result = await queryComoClinica(
      req.clinicaId,
      isRecepcao
        ? 'SELECT * FROM pacientes WHERE clinica_id=$1 ORDER BY nome_completo'
        : 'SELECT * FROM pacientes WHERE usuario_id=$1 AND clinica_id=$2 ORDER BY nome_completo',
      isRecepcao ? [req.clinicaId] : [req.usuarioId, req.clinicaId]
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao buscar pacientes.' });
  }
});

// Criar paciente.
// Recepção deve informar a quem (usuario_id) o paciente pertence, já que ela cadastra
// em nome de um profissional. Os demais perfis sempre cadastram para si mesmos.
router.post('/', async (req, res) => {
  const p = req.body;
  try {
    let donoId = req.usuarioId;
    if (req.role === 'recepcao') {
      if (!p.usuario_id) return res.status(400).json({ erro: 'Selecione o profissional responsável pelo paciente.' });
      const dono = await queryComoClinica(
        req.clinicaId,
        "SELECT id FROM usuarios WHERE id=$1 AND role != 'recepcao' AND clinica_id=$2",
        [p.usuario_id, req.clinicaId]
      );
      if (!dono.rows[0]) return res.status(400).json({ erro: 'Profissional responsável inválido.' });
      donoId = p.usuario_id;
    }
    const result = await queryComoClinica(
      req.clinicaId,
      `INSERT INTO pacientes
        (clinica_id, usuario_id, nome_completo, cpf, sexo, data_nascimento, idade, telefone,
         contato_emergencia, nome_contato_emergencia, valor_sessao, dynamic_answers_json, link_meet)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       RETURNING *`,
      [req.clinicaId, donoId, p.nome_completo, p.cpf, p.sexo, p.data_nascimento,
       p.idade || null, p.telefone, p.contato_emergencia, p.nome_contato_emergencia,
       p.valor_sessao || null, p.dynamic_answers_json || '{}', limparLinkMeet(p.link_meet)]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ erro: 'CPF já cadastrado nesta clínica.' });
    console.error(err);
    res.status(500).json({ erro: 'Erro ao criar paciente.' });
  }
});

// Atualizar paciente — recepção não pode editar dados clínicos; profissional só edita os próprios.
router.put('/:id', async (req, res) => {
  if (req.role === 'recepcao') return res.status(403).json({ erro: 'O perfil Recepção não pode editar dados de pacientes.' });
  const p = req.body;
  try {
    const result = await queryComoClinica(
      req.clinicaId,
      `UPDATE pacientes SET
        nome_completo=$1, cpf=$2, sexo=$3, data_nascimento=$4, idade=$5, telefone=$6,
        contato_emergencia=$7, nome_contato_emergencia=$8, valor_sessao=$9,
        dynamic_answers_json=$10, link_meet=$11, updated_at=now()
       WHERE id=$12 AND usuario_id=$13 AND clinica_id=$14 RETURNING *`,
      [p.nome_completo, p.cpf, p.sexo, p.data_nascimento, p.idade || null, p.telefone,
       p.contato_emergencia, p.nome_contato_emergencia, p.valor_sessao || null,
       p.dynamic_answers_json || '{}', limparLinkMeet(p.link_meet), req.params.id, req.usuarioId, req.clinicaId]
    );
    if (!result.rows[0]) return res.status(404).json({ erro: 'Paciente não encontrado.' });
    res.json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ erro: 'Esse CPF já está cadastrado em outro paciente desta clínica.' });
    console.error(err);
    res.status(500).json({ erro: 'Erro ao atualizar paciente.' });
  }
});

// Atualiza só o link do Meet do paciente (usado direto no prontuário). Profissional só altera os próprios.
router.put('/:id/link-meet', async (req, res) => {
  if (req.role === 'recepcao') return res.status(403).json({ erro: 'O perfil Recepção não pode editar dados de pacientes.' });
  try {
    const bruto = String((req.body && req.body.link_meet) || '').trim();
    const link = limparLinkMeet(bruto);
    if (bruto && !link) return res.status(400).json({ erro: 'Link inválido.' });
    const result = await queryComoClinica(
      req.clinicaId,
      'UPDATE pacientes SET link_meet=$1 WHERE id=$2 AND usuario_id=$3 AND clinica_id=$4 RETURNING id, link_meet',
      [link, req.params.id, req.usuarioId, req.clinicaId]
    );
    if (!result.rows[0]) return res.status(404).json({ erro: 'Paciente não encontrado.' });
    res.json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao salvar o link.' });
  }
});

// Excluir paciente — mesma regra: recepção não pode, profissional só exclui os próprios.
router.delete('/:id', async (req, res) => {
  if (req.role === 'recepcao') return res.status(403).json({ erro: 'O perfil Recepção não pode excluir pacientes.' });
  try {
    await queryComoClinica(
      req.clinicaId,
      'DELETE FROM pacientes WHERE id=$1 AND usuario_id=$2 AND clinica_id=$3',
      [req.params.id, req.usuarioId, req.clinicaId]
    );
    res.json({ sucesso: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ erro: 'Erro ao excluir paciente.' });
  }
});

module.exports = router;
