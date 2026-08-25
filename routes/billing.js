const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const Stripe = require('stripe');
const { pool, queryComoClinica } = require('../db');
const { exigirLogin } = require('../middleware/auth');
const { enviarEmailBoasVindas, enviarEmailRenovacao, enviarEmailFalhaPagamento } = require('../email');
const { planoPeloPriceId, limitesDoPlano } = require('../planos');

const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const router = express.Router();

function gerarSenhaProvisoria() {
  // Senha fácil de digitar/ler no e-mail, mas com bastante entropia.
  return crypto.randomBytes(6).toString('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, 10);
}

// Cria a clínica + usuário admin a partir de um pagamento aprovado.
async function provisionarClinica({ email, nome, stripeCustomerId, stripeSubscriptionId, acessoExpiraEm, plano }) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const clinicaRes = await client.query(
      `INSERT INTO clinicas (nome, stripe_customer_id, stripe_subscription_id, assinatura_status, acesso_expira_em, plano)
       VALUES ($1,$2,$3,'ativa',$4,$5) RETURNING id`,
      [nome || 'Minha Clínica', stripeCustomerId, stripeSubscriptionId, acessoExpiraEm, plano]
    );
    const clinicaId = clinicaRes.rows[0].id;

    const senhaProvisoria = gerarSenhaProvisoria();
    const hash = await bcrypt.hash(senhaProvisoria, 12);
    await client.query(
      `INSERT INTO usuarios (clinica_id, nome, usuario, senha_hash, role) VALUES ($1,$2,$3,$4,'admin')`,
      [clinicaId, nome || 'Administrador(a)', email.toLowerCase(), hash]
    );

    await client.query('COMMIT');
    return { clinicaId, senhaProvisoria };
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

// O Stripe precisa do corpo "cru" da requisição (sem JSON.parse) pra verificar a assinatura.
router.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Assinatura do webhook inválida:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  try {
    switch (event.type) {
      // Primeiro pagamento aprovado — cria a clínica do zero.
      case 'checkout.session.completed': {
        const session = event.data.object;
        const email = session.customer_details?.email || session.customer_email;
        const nome = session.customer_details?.name || '';
        const subscription = await stripe.subscriptions.retrieve(session.subscription);
        const acessoExpiraEm = new Date(subscription.current_period_end * 1000);
        const plano = planoPeloPriceId(subscription.items.data[0]?.price?.id);

        const jaExiste = await pool.query('SELECT id FROM clinicas WHERE stripe_customer_id=$1', [session.customer]);
        if (jaExiste.rows[0]) break; // evita duplicar se o Stripe reenviar o mesmo evento

        const emailJaCadastrado = await pool.query('SELECT id FROM usuarios WHERE usuario=$1', [String(email || '').toLowerCase()]);
        if (emailJaCadastrado.rows[0]) {
          console.error(`[billing] E-mail "${email}" já tem cadastro no sistema — pagamento aprovado, mas não foi possível criar uma clínica nova automaticamente. Verifique manualmente.`);
          break;
        }

        const { senhaProvisoria } = await provisionarClinica({
          email, nome,
          stripeCustomerId: session.customer,
          stripeSubscriptionId: session.subscription,
          acessoExpiraEm,
          plano
        });

        await enviarEmailBoasVindas({
          para: email,
          nomeClinica: nome || 'Sua clínica',
          nomeAdmin: nome || 'Profissional',
          email,
          senhaProvisoria,
          urlSistema: process.env.URL_SISTEMA || 'https://seusistema.netlify.app'
        });
        break;
      }

      // Cobrança recorrente aprovada — renova o acesso.
      case 'invoice.payment_succeeded': {
        const invoice = event.data.object;
        if (invoice.billing_reason === 'subscription_create') break; // já tratado no checkout.session.completed
        const subscription = await stripe.subscriptions.retrieve(invoice.subscription);
        const acessoExpiraEm = new Date(subscription.current_period_end * 1000);

        const result = await pool.query(
          `UPDATE clinicas SET assinatura_status='ativa', acesso_expira_em=$1 WHERE stripe_customer_id=$2 RETURNING id`,
          [acessoExpiraEm, invoice.customer]
        );
        if (result.rows[0]) {
          const usuario = await pool.query('SELECT nome, usuario FROM usuarios WHERE clinica_id=$1 ORDER BY created_at LIMIT 1', [result.rows[0].id]);
          if (usuario.rows[0]) {
            await enviarEmailRenovacao({ para: usuario.rows[0].usuario, nomeAdmin: usuario.rows[0].nome, novaDataExpiracao: acessoExpiraEm });
          }
        }
        break;
      }

      // Cobrança falhou — avisa, mas só bloqueia de fato se a assinatura for cancelada depois.
      case 'invoice.payment_failed': {
        const invoice = event.data.object;
        const result = await pool.query(
          `UPDATE clinicas SET assinatura_status='inadimplente' WHERE stripe_customer_id=$1 RETURNING id`,
          [invoice.customer]
        );
        if (result.rows[0]) {
          const usuario = await pool.query('SELECT nome, usuario FROM usuarios WHERE clinica_id=$1 ORDER BY created_at LIMIT 1', [result.rows[0].id]);
          if (usuario.rows[0]) {
            await enviarEmailFalhaPagamento({ para: usuario.rows[0].usuario, nomeAdmin: usuario.rows[0].nome });
          }
        }
        break;
      }

      // Assinatura cancelada (pelo cliente ou após falhas repetidas) — bloqueia o acesso.
      case 'customer.subscription.deleted': {
        const subscription = event.data.object;
        await pool.query(
          `UPDATE clinicas SET assinatura_status='cancelada' WHERE stripe_customer_id=$1`,
          [subscription.customer]
        );
        break;
      }

      // Cliente trocou de plano sozinho pelo Portal do Cliente (upgrade ou downgrade).
      case 'customer.subscription.updated': {
        const subscription = event.data.object;
        const plano = planoPeloPriceId(subscription.items.data[0]?.price?.id);
        await pool.query(
          `UPDATE clinicas SET plano=$1 WHERE stripe_customer_id=$2`,
          [plano, subscription.customer]
        );
        break;
      }
    }

    res.json({ recebido: true });
  } catch (err) {
    console.error('Erro ao processar webhook do Stripe:', err);
    res.status(500).json({ erro: 'Erro ao processar evento.' });
  }
});

// ── Rotas autenticadas (usadas pelo próprio app, não pelo Stripe) ──────────

// Gera um link temporário pro cliente gerenciar a própria assinatura
// (trocar de plano, atualizar cartão, cancelar) — tudo pelo próprio Stripe.
router.get('/portal', exigirLogin, async (req, res) => {
  if (req.role !== 'admin') return res.status(403).json({ erro: 'Apenas o administrador pode gerenciar a assinatura.' });
  try {
    const clinica = await pool.query('SELECT stripe_customer_id FROM clinicas WHERE id=$1', [req.clinicaId]);
    const stripeCustomerId = clinica.rows[0]?.stripe_customer_id;
    if (!stripeCustomerId) return res.status(400).json({ erro: 'Esta clínica não tem uma assinatura vinculada ao Stripe.' });

    const session = await stripe.billingPortal.sessions.create({
      customer: stripeCustomerId,
      return_url: process.env.URL_SISTEMA || 'https://seusistema.netlify.app'
    });
    res.json({ url: session.url });
  } catch (err) {
    console.error('Erro ao criar sessão do portal:', err);
    res.status(500).json({ erro: 'Não foi possível abrir o portal de assinatura.' });
  }
});

// Retorna o plano atual da clínica, os limites dele, e quantos usuários já existem.
router.get('/status', exigirLogin, async (req, res) => {
  try {
    const clinica = await pool.query('SELECT plano, assinatura_status, acesso_expira_em FROM clinicas WHERE id=$1', [req.clinicaId]);
    const plano = clinica.rows[0]?.plano || 'padrao';
    const limites = limitesDoPlano(plano);

    const contagem = await queryComoClinica(
      req.clinicaId,
      "SELECT role, COUNT(*)::int as total FROM usuarios WHERE clinica_id=$1 GROUP BY role",
      [req.clinicaId]
    );
    const profissionaisUsados = contagem.rows.filter(r => r.role === 'admin' || r.role === 'user').reduce((s, r) => s + r.total, 0);
    const recepcaoUsados = contagem.rows.filter(r => r.role === 'recepcao').reduce((s, r) => s + r.total, 0);

    res.json({
      plano,
      nomePlano: limites.nome,
      assinaturaStatus: clinica.rows[0]?.assinatura_status,
      acessoExpiraEm: clinica.rows[0]?.acesso_expira_em,
      profissionais: { usados: profissionaisUsados, limite: limites.profissionais },
      recepcao: { usados: recepcaoUsados, limite: limites.recepcao }
    });
  } catch (err) {
    console.error('Erro ao buscar status do plano:', err);
    res.status(500).json({ erro: 'Erro ao buscar informações do plano.' });
  }
});

module.exports = router;
