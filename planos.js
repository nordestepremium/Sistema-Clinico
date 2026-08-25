/**
 * planos.js — definição central dos três níveis de venda.
 * Se um dia você quiser mudar os limites ou os nomes, é só editar aqui.
 */
const LIMITES_PLANO = {
  padrao:  { nome: 'Padrão',  profissionais: 1, recepcao: 0 },
  pro:     { nome: 'Pró',     profissionais: 3, recepcao: 1 },
  premium: { nome: 'Premium', profissionais: 6, recepcao: 1 }
};

function limitesDoPlano(plano) {
  return LIMITES_PLANO[plano] || LIMITES_PLANO.padrao;
}

// Descobre o plano a partir do ID do preço do Stripe (configurado nas variáveis de ambiente).
function planoPeloPriceId(priceId) {
  if (priceId === process.env.STRIPE_PRICE_PRO) return 'pro';
  if (priceId === process.env.STRIPE_PRICE_PREMIUM) return 'premium';
  if (priceId === process.env.STRIPE_PRICE_PADRAO) return 'padrao';
  return 'padrao'; // se não reconhecer o preço, cai no mais restrito por segurança
}

module.exports = { LIMITES_PLANO, limitesDoPlano, planoPeloPriceId };
