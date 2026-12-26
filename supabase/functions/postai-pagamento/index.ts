// Postaí Envios — pagamento Pix automático via Mercado Pago + liberação da etiqueta.
// Segredos esperados (Edge Functions > Secrets no Supabase):
//   MERCADOPAGO_ACCESS_TOKEN  — access token de PRODUÇÃO do Mercado Pago
//   SUPERFRETE_TOKEN          — já usado pela cotação/etiqueta
// Opcional: SUPERFRETE_AMBIENTE = "producao" (padrão) ou "sandbox".
// SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY são injetados automaticamente
// nas Edge Functions; a service role NUNCA vai para o navegador.
//
// Fluxo: lojista paga o total (frete + taxa de 15%, mínimo R$ 2,00) no Pix
// do Mercado Pago -> o MP avisa no webhook -> conferimos o pagamento direto
// na API do MP (nunca confiamos no corpo do webhook) -> emitimos e pagamos
// a etiqueta na SuperFrete com o saldo do dono -> PDF e rastreio liberados.
// Comprovante/OCR foi descartado: print se falsifica; confirmação válida é
// só a do Mercado Pago.
//
// No painel, esta função é criada com Verify JWT DESLIGADO: criar/status são
// públicos (com rate limit e validação) e o webhook do MP não manda JWT.

// CORS fechado: só o site oficial lê as respostas no navegador.
// Origem estranha recebe a primeira da lista e o navegador bloqueia.
const ORIGENS_PERMITIDAS = [
  "https://postaienvios.com.br",
  "https://www.postaienvios.com.br",
];
function corsHeaders(req: Request) {
  const origem = req.headers.get("origin") || "";
  return {
    "Access-Control-Allow-Origin": ORIGENS_PERMITIDAS.includes(origem)
      ? origem
      : ORIGENS_PERMITIDAS[0],
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
  };
}

function json(req: Request, body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json" },
  });
}

// IP confiável: o ÚLTIMO item do x-forwarded-for é o que a plataforma
// injeta; os anteriores podem ser forjados por quem chama.
function ipCliente(req: Request) {
  const partes = (req.headers.get("x-forwarded-for") || "").split(",");
  return partes[partes.length - 1]?.trim() || "desconhecido";
}

// Corpo gigante é recusado antes de ler/interpretar qualquer dado.
function corpoGrande(req: Request) {
  const len = Number(req.headers.get("content-length"));
  return Number.isFinite(len) && len > 32768;
}


// Lê o JSON com teto de tamanho também na leitura (quem manda sem
// content-length não escapa). Retorna {grande} ou {body} ou {invalido}.
async function lerJson(req: Request) {
  const textoCorpo = await req.text().catch(() => "");
  if (textoCorpo.length > 32768) return { grande: true as const };
  try {
    return { body: JSON.parse(textoCorpo) as Record<string, any> };
  } catch {
    return { invalido: true as const };
  }
}

// Rate limit persistente no banco (RPC postai_rate_check, ver seguranca.sql):
// não zera por instância e não multiplica. Se a RPC falhar, NÃO libera:
// cai para limite em memória com metade do teto e registra no log.
const hitsMemoria = new Map<string, number[]>();
function rateMemoria(chave: string, limite: number, janelaSeg: number) {
  const agora = Date.now();
  const corte = agora - janelaSeg * 1000;
  const lista = (hitsMemoria.get(chave) ?? []).filter((t) => t > corte);
  lista.push(agora);
  hitsMemoria.set(chave, lista);
  if (hitsMemoria.size > 5000) {
    for (const [k, v] of hitsMemoria) {
      if (!v.length || v[v.length - 1] <= corte) hitsMemoria.delete(k);
    }
  }
  return lista.length <= Math.max(1, Math.floor(limite / 2));
}
async function rateCheck(chave: string, limite: number, janelaSeg: number): Promise<boolean> {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (url && key) {
    try {
      const resp = await fetch(`${url}/rest/v1/rpc/postai_rate_check`, {
        method: "POST",
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ p_chave: chave, p_limite: limite, p_janela_seg: janelaSeg }),
      });
      const data = await resp.json().catch(() => null);
      if (resp.ok && typeof data === "boolean") return data;
      console.error("postai_rate_check falhou", resp.status, JSON.stringify(data).slice(0, 200));
    } catch (e) {
      console.error("postai_rate_check erro", String(e).slice(0, 200));
    }
  } else {
    console.error("postai_rate_check sem SUPABASE_URL/SERVICE_ROLE_KEY; usando memória apertada");
  }
  return rateMemoria(chave, limite, janelaSeg);
}

const NOTIFICATION_URL =
  "https://cuxafsrnazhukrxxktkf.supabase.co/functions/v1/postai-pagamento/webhook";

// Taxa do dono (2026-12-22): 15% sobre o frete, mínimo R$ 2,00.
const TAXA_PERCENTUAL = 0.15;
const TAXA_MINIMA = 2.0;

// Seguro ligado por padrão (decisão do dono); só desliga com false explícito.
// Chamadas antigas sem o flag continuam com seguro, como sempre foi.
const flagSeguro = (v: unknown) => !(v === false || v === "false" || v === 0 || v === "0");

const digitos = (v: unknown) => String(v ?? "").replace(/\D/g, "");
const texto = (v: unknown, max = 120) => String(v ?? "").trim().slice(0, max);
const num = (v: unknown, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
};
const centavos = (v: number) => Math.round(v * 100);


// CPF com dígito verificador (CNPJ de 14 dígitos mantém só o tamanho).
function cpfValido(d: string) {
  if (d.length !== 11 || /^(\d)\1{10}$/.test(d)) return false;
  for (let t = 9; t < 11; t++) {
    let soma = 0;
    for (let i = 0; i < t; i++) soma += Number(d[i]) * (t + 1 - i);
    let dig = (soma * 10) % 11;
    if (dig === 10) dig = 0;
    if (dig !== Number(d[t])) return false;
  }
  return true;
}

// Hash SHA-256 em hex: token de status e e-mail do rate limit nunca
// são guardados em texto puro.
async function sha256Hex(textoPuro: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(textoPuro));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function gerarTokenAcesso() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- Supabase (PostgREST com service role, só no servidor) ----------
function sbConfig() {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  return url && key ? { url, key } : null;
}

async function sb(path: string, method: string, body?: unknown) {
  const cfg = sbConfig();
  if (!cfg) return { ok: false, status: 503, data: null as any };
  const resp = await fetch(`${cfg.url}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: cfg.key,
      Authorization: `Bearer ${cfg.key}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await resp.json().catch(() => null);
  return { ok: resp.ok, status: resp.status, data };
}

// ---------- SuperFrete ----------
function sfConfig() {
  const token = Deno.env.get("SUPERFRETE_TOKEN");
  if (!token) return null;
  const ambiente = (Deno.env.get("SUPERFRETE_AMBIENTE") || "producao").toLowerCase();
  const base = ambiente === "sandbox"
    ? "https://sandbox.superfrete.com"
    : "https://api.superfrete.com";
  return { token, ambiente, base };
}

async function superfrete(path: string, method: string, payload?: unknown) {
  const cfg = sfConfig();
  if (!cfg) return { ok: false, status: 503, data: null as any };
  const resp = await fetch(`${cfg.base}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${cfg.token}`,
      "User-Agent": "PostaiEnvios/1.0 (josueappsantos@gmail.com)",
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => null);
  return { ok: resp.ok, status: resp.status, data };
}

// ---------- Mercado Pago ----------
async function mercadoPago(path: string, method: string, payload?: unknown, idempotencyKey?: string) {
  const token = Deno.env.get("MERCADOPAGO_ACCESS_TOKEN");
  if (!token) return { ok: false, status: 503, data: null as any };
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (idempotencyKey) headers["X-Idempotency-Key"] = idempotencyKey;
  const resp = await fetch(`https://api.mercadopago.com${path}`, {
    method,
    headers,
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => null);
  return { ok: resp.ok, status: resp.status, data };
}

// ---------- Validação do envio (mesma da postai-etiqueta) ----------
type Endereco = {
  name: string;
  address: string;
  number: string;
  district: string;
  city: string;
  state_abbr: string;
  postal_code: string;
};

function montarEndereco(raw: any): Endereco | null {
  if (!raw || typeof raw !== "object") return null;
  const end: Endereco = {
    name: texto(raw.name, 80),
    address: texto(raw.address, 120),
    number: texto(raw.number, 20),
    district: texto(raw.district, 80),
    city: texto(raw.city, 80),
    state_abbr: texto(raw.state_abbr, 2).toUpperCase(),
    postal_code: digitos(raw.postal_code),
  };
  if (!end.name || !end.address || !end.number || !end.district || !end.city) return null;
  if (!/^[A-Z]{2}$/.test(end.state_abbr)) return null;
  if (end.postal_code.length !== 8) return null;
  return end;
}

type Envio = {
  from: Endereco;
  to: Endereco & { document: string; email?: string };
  service: number;
  products: { name: string; quantity: number; unitary_value: number }[];
  volumes: { height: number; width: number; length: number; weight: number };
  declarado: number;
  seguro: boolean;
  emailLojista: string;
};

function validarEnvio(body: any): { envio: Envio } | { erro: string } {
  const from = montarEndereco(body.from);
  if (!from) return { erro: "Confira os dados do remetente: nome, endereço completo e CEP com 8 dígitos." };
  const toBase = montarEndereco(body.to);
  if (!toBase) return { erro: "Confira os dados do destinatário: nome, endereço completo e CEP com 8 dígitos." };

  const documento = digitos(body.to?.document);
  if ((documento.length !== 11 && documento.length !== 14) ||
      (documento.length === 11 && !cpfValido(documento))) {
    return { erro: "Informe um CPF válido (11 dígitos) ou CNPJ (14 dígitos) do destinatário." };
  }
  const emailDest = texto(body.to?.email, 120);

  // Serviços: 1 PAC, 2 SEDEX, 17 Mini Envios, 3 Jadlog, 31 Loggi.
  const service = Number(body.service);
  if (![1, 2, 17, 3, 31].includes(service)) {
    return { erro: "Escolha uma transportadora válida na cotação." };
  }

  const produtoRaw = Array.isArray(body.products) ? body.products[0] : null;
  const produtoNome = texto(produtoRaw?.name, 80);
  const quantidade = num(produtoRaw?.quantity, 1, 100);
  const valorUnitario = num(produtoRaw?.unitary_value, 0.01, 3000);
  if (!produtoNome || !quantidade || !Number.isInteger(quantidade) || !valorUnitario) {
    return { erro: "Informe nome do produto, quantidade e valor." };
  }

  const vol = body.volumes ?? {};
  const height = num(vol.height, 1, 100);
  const width = num(vol.width, 1, 100);
  const length = num(vol.length, 1, 100);
  const weight = num(vol.weight, 0.01, 30);
  if (!height || !width || !length || !weight) {
    return { erro: "Peso até 30 kg e medidas até 100 cm por lado." };
  }

  // O Mercado Pago exige e-mail do pagador no Pix.
  const emailLojista = texto(body.email_lojista, 120).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailLojista)) {
    return { erro: "Informe um e-mail válido para o pagamento Pix." };
  }

  return {
    envio: {
      from,
      to: { ...toBase, document: documento, ...(emailDest ? { email: emailDest } : {}) },
      service,
      products: [{ name: produtoNome, quantity: quantidade, unitary_value: valorUnitario }],
      volumes: { height, width, length, weight },
      declarado: Math.min(quantidade * valorUnitario, 3000),
      // Guardado dentro de dados (jsonb), sem migration.
      seguro: flagSeguro(body.seguro),
      emailLojista,
    },
  };
}

// Recota o frete no servidor: o valor que o navegador manda NÃO é confiável
// (daria pra adulterar e pagar menos). O frete cobrado é o da SuperFrete
// agora, para o serviço escolhido, com as mesmas medidas e valor declarado.
async function recotarFrete(envio: Envio): Promise<number | null> {
  const { ok, data } = await superfrete("/api/v0/calculator", "POST", {
    from: { postal_code: envio.from.postal_code },
    to: { postal_code: envio.to.postal_code },
    services: String(envio.service),
    options: {
      own_hand: false,
      receipt: false,
      // Recotação respeita a escolha do lojista; o custo do seguro já está
      // dentro do frete cotado, sem taxa nova por cima.
      insurance_value: envio.seguro ? envio.declarado : 0,
      use_insurance_value: envio.seguro && envio.declarado > 0,
    },
    package: envio.volumes,
  });
  if (!ok || !Array.isArray(data)) return null;
  const opcao = data.find((o: any) => Number(o.id) === envio.service && !o.has_error);
  const preco = Number(opcao?.price);
  return Number.isFinite(preco) && preco > 0 ? preco : null;
}

function calcularConta(frete: number) {
  // Taxa de 15% sobre o frete, mínimo R$ 2,00, arredondada pra cima em centavos.
  const taxa = Math.ceil(Math.max(frete * TAXA_PERCENTUAL, TAXA_MINIMA) * 100) / 100;
  const total = Math.round((frete + taxa) * 100) / 100;
  return { frete: Math.round(frete * 100) / 100, taxa, total };
}

// ---------- E-mail da etiqueta (Resend) ----------
// Envia PDF + rastreio para o e-mail que o lojista usou no Pix. Sem
// RESEND_API_KEY, simplesmente não envia. Falha de e-mail nunca quebra
// emissão/status: só registra no log. Sem dados pessoais além do
// próprio e-mail do cliente.
async function enviarEtiquetaEmail(
  pedido: any,
  tracking: string | null,
  pdfUrl: string | null,
): Promise<boolean> {
  try {
    const chave = Deno.env.get("RESEND_API_KEY");
    if (!chave) return false;
    const email = String(pedido?.dados?.emailLojista || "").toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return false;
    const de = Deno.env.get("POSTAI_EMAIL_FROM") ||
      "Postaí Envios <onboarding@resend.dev>";
    const rastreioHtml = tracking
      ? `<p>Código de rastreio: <strong>${tracking}</strong></p>`
      : "";
    const pdfHtml = pdfUrl
      ? `<p><a href="${pdfUrl}" style="display:inline-block;background:#0b4f3a;color:#ffffff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:bold">Baixar etiqueta (PDF)</a></p>`
      : "";
    const html = `<div style="font-family:Arial,sans-serif;color:#222;max-width:520px">` +
      `<h2>Sua etiqueta Postaí está pronta</h2>` +
      `<p>Pagamento confirmado e etiqueta liberada para impressão.</p>` +
      `<p>Código do pedido: <strong>${pedido.id}</strong></p>` +
      rastreioHtml + pdfHtml +
      `<p>Fechou a página? Volte em <a href="https://postaienvios.com.br">postaienvios.com.br</a>, ` +
      `seção <strong>Minhas etiquetas</strong>, e recupere com o código do pedido e este e-mail.</p>` +
      `<p>Postaí Envios by Synapse</p></div>`;
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${chave}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: de,
        to: [email],
        subject: "Sua etiqueta Postaí está pronta",
        html,
      }),
    });
    if (!r.ok) {
      console.error("enviarEtiquetaEmail: Resend HTTP", r.status);
      return false;
    }
    return true;
  } catch (e) {
    console.error("enviarEtiquetaEmail:", e instanceof Error ? e.message : e);
    return false;
  }
}

// ---------- Emissão da etiqueta após pagamento confirmado ----------
// Mesma sequência da postai-etiqueta: criar (pending) -> pagar (checkout)
// -> PDF. Qualquer falha vira pago_erro_emissao: o pagamento do lojista
// fica registrado e o dono resolve na mão, sem perder o dinheiro.
async function emitirEtiqueta(pedido: any): Promise<void> {
  const envio: Envio = pedido.dados;
  // Pedidos antigos, gravados antes do flag existir, eram com seguro.
  const seguro = envio.seguro !== false;
  try {
    const criada = await superfrete("/api/v0/cart", "POST", {
      from: envio.from,
      to: envio.to,
      service: envio.service,
      products: envio.products,
      volumes: envio.volumes,
      // Sem seguro, a doc da SuperFrete pede insurance_value null.
      options: { insurance_value: seguro ? envio.declarado : null, receipt: false, own_hand: false },
      platform: "postaienvios",
    });
    if (!criada.ok || !criada.data?.id) {
      throw new Error("criar etiqueta: " + (criada.data?.message || `HTTP ${criada.status}`));
    }
    const etiquetaId = String(criada.data.id);
    // Guarda o id já: se o checkout falhar (ex.: sem saldo), o dono paga
    // esta mesma etiqueta depois, sem criar outra.
    await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", { etiqueta_id: etiquetaId });

    // Proteção: não pagar etiqueta mais cara que o total recebido do lojista
    // (preço divergiu da cotação). Dono confere e resolve manual.
    const precoEtiqueta = Number(criada.data.price);
    if (Number.isFinite(precoEtiqueta) && centavos(precoEtiqueta) > centavos(Number(pedido.total))) {
      throw new Error(
        `preço da etiqueta (R$ ${precoEtiqueta}) acima do total recebido (R$ ${pedido.total})`,
      );
    }

    const paga = await superfrete("/api/v0/checkout", "POST", { orders: [etiquetaId] });
    if (!paga.ok) {
      throw new Error("pagar etiqueta: " + (paga.data?.message || `HTTP ${paga.status}`));
    }
    const pedidoSf = Array.isArray(paga.data)
      ? paga.data[0]
      : (paga.data?.orders?.[0] ?? paga.data);
    let tracking = pedidoSf?.tracking || null;

    const impressa = await superfrete("/api/v0/tag/print", "POST", { orders: [etiquetaId] });
    const pdfUrl = impressa.ok ? (impressa.data?.url || null) : null;

    if (!tracking) {
      const info = await superfrete(`/api/v0/order/info/${encodeURIComponent(etiquetaId)}`, "GET");
      if (info.ok) tracking = info.data?.tracking || null;
    }

    await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
      status: "etiqueta_liberada",
      etiqueta_id: etiquetaId,
      tracking,
      pdf_url: pdfUrl,
      erro: pdfUrl ? null : "Etiqueta paga, mas o PDF não gerou na hora; dono reemite o PDF.",
      liberado_em: new Date().toISOString(),
    });
    // E-mail com PDF/rastreio; falha aqui não desfaz a liberação.
    await enviarEtiquetaEmail(pedido, tracking, pdfUrl);
  } catch (e) {
    await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
      status: "pago_erro_emissao",
      erro: String(e instanceof Error ? e.message : e).slice(0, 500),
    }).catch(() => null);
  }
}


// Ponto de postagem do pedido (objeto `pudo` da SuperFrete): só existe
// quando a transportadora indica um ponto; null = agência/unidade.
// A API não lista pontos por CEP — nunca inventamos endereço aqui.
function formatarPontoPostagem(pudo: any): string | null {
  if (!pudo || typeof pudo !== "object") return null;
  const unit = texto(pudo.unit, 120);
  const address = texto(pudo.address, 160);
  const number = texto(pudo.number, 20);
  const district = texto(pudo.district, 80);
  const city = texto(pudo.city, 80);
  const state = texto(pudo.state, 2).toUpperCase();
  const cep = digitos(pudo.postal_code);
  if (!address && !unit) return null;
  const partes = [
    unit,
    [address, number].filter(Boolean).join(", "),
    district,
    [city, state].filter(Boolean).join("/"),
    cep.length === 8 ? "CEP " + cep.slice(0, 5) + "-" + cep.slice(5) : "",
  ].filter(Boolean);
  return partes.length ? partes.join(" — ") : null;
}
function nomeTransportadora(service: unknown): string | null {
  const nomes: Record<number, string> = {
    1: "Correios", 2: "Correios", 17: "Correios", 3: "Jadlog", 31: "Loggi",
  };
  return nomes[Number(service)] ?? null;
}

// ---------- Refresh da etiqueta liberada ----------
// O PDF gerado na emissão pode abrir vazio ("Nenhuma etiqueta disponível
// para impressão neste link") e o rastreio pode vir nulo. Para pedido já
// liberado, reconsultamos a SuperFrete (order/info + tag/print de novo),
// gravamos tracking/pdf_url frescos e devolvemos os valores novos.
// Qualquer falha aqui devolve o que já estava gravado: o polling do
// lojista nunca quebra por causa do refresh.
async function refrescarEtiqueta(pedido: any): Promise<{ tracking: string | null; pdf_url: string | null; ponto_postagem: string | null }> {
  const atual = { tracking: pedido.tracking ?? null, pdf_url: pedido.pdf_url ?? null, ponto_postagem: null as string | null };
  const etiquetaId = texto(pedido.etiqueta_id, 80);
  if (pedido.status !== "etiqueta_liberada" || !etiquetaId) return atual;
  try {
    let tracking = atual.tracking;
    let pontoPostagem: string | null = null;
    const info = await superfrete(`/api/v0/order/info/${encodeURIComponent(etiquetaId)}`, "GET");
    if (info.ok && info.data?.tracking) tracking = String(info.data.tracking);
    if (info.ok) pontoPostagem = formatarPontoPostagem(info.data?.pudo);

    const impressa = await superfrete("/api/v0/tag/print", "POST", { orders: [etiquetaId] });
    const pdfUrl = impressa.ok && impressa.data?.url ? String(impressa.data.url) : atual.pdf_url;

    if (tracking !== atual.tracking || pdfUrl !== atual.pdf_url) {
      await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
        tracking,
        pdf_url: pdfUrl,
        erro: pdfUrl ? null : "Etiqueta paga, mas o PDF não gerou na hora; dono reemite o PDF.",
      }).catch(() => null);
    }
    return { tracking, pdf_url: pdfUrl, ponto_postagem: pontoPostagem };
  } catch {
    return atual;
  }
}

// ---------- Webhook do Mercado Pago ----------
// Não confiamos no corpo: buscamos o pagamento na API do MP com o token,
// conferimos status, external_reference e valor contra o pedido gravado.
async function tratarWebhook(req: Request) {
  let paymentId = "";
  try {
    const url = new URL(req.url);
    paymentId = texto(url.searchParams.get("data.id") || url.searchParams.get("id"), 40);
    if (!paymentId && req.method === "POST") {
      const lido = await lerJson(req);
      const corpo = "body" in lido ? lido.body : null;
      paymentId = texto(corpo?.data?.id ?? corpo?.id, 40);
    }
  } catch {
    paymentId = "";
  }
  // Responde 200 mesmo sem id: notificação estranha não deve gerar retentativa infinita.
  if (!/^\d+$/.test(paymentId)) return json(req, { ok: true });

  const pagamento = await mercadoPago(`/v1/payments/${paymentId}`, "GET");
  if (!pagamento.ok || !pagamento.data) return json(req, { ok: true });
  const pg = pagamento.data;
  if (pg.status !== "approved") return json(req, { ok: true });

  const pedidoId = texto(pg.external_reference, 60);
  if (!/^[0-9a-f-]{36}$/i.test(pedidoId)) return json(req, { ok: true });

  const busca = await sb(`postai_pedidos?id=eq.${pedidoId}&select=*`, "GET");
  const pedido = Array.isArray(busca.data) ? busca.data[0] : null;
  if (!pedido) return json(req, { ok: true });

  // Valor pago precisa bater com o total do pedido, centavo a centavo.
  if (centavos(Number(pg.transaction_amount)) !== centavos(Number(pedido.total))) {
    await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
      erro: `Valor pago (R$ ${pg.transaction_amount}) difere do total do pedido (R$ ${pedido.total}); conferir manual.`,
    }).catch(() => null);
    return json(req, { ok: true });
  }

  // Trava de idempotência: só quem virar o status de aguardando_pagamento
  // para emitindo_etiqueta emite. Webhook repetido encontra outro status
  // e não emite de novo.
  const trava = await sb(
    `postai_pedidos?id=eq.${pedido.id}&status=eq.aguardando_pagamento`,
    "PATCH",
    {
      status: "emitindo_etiqueta",
      mp_payment_id: paymentId,
      pago_em: new Date().toISOString(),
    },
  );
  const travado = Array.isArray(trava.data) && trava.data.length > 0;
  if (!travado) return json(req, { ok: true });

  // Emite já nesta chamada; erro de emissão fica registrado no pedido
  // (pago_erro_emissao) e mesmo assim respondemos 200 ao MP.
  await emitirEtiqueta({ ...pedido, status: "emitindo_etiqueta" });
  return json(req, { ok: true });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });

  const url = new URL(req.url);
  const ip = ipCliente(req);
  if (corpoGrande(req)) return json(req, { erro: "Dados inválidos." }, 413);

  // Webhook do Mercado Pago: /postai-pagamento/webhook (não depende de CORS)
  if (url.pathname.endsWith("/webhook")) {
    if (!(await rateCheck(`webhook:${ip}`, 120, 60))) return json(req, { ok: true });
    return tratarWebhook(req);
  }

  if (req.method !== "POST") return json(req, { erro: "Método não permitido." }, 405);

  const lido = await lerJson(req);
  if ("grande" in lido) return json(req, { erro: "Dados inválidos." }, 413);
  if ("invalido" in lido) return json(req, { erro: "Dados inválidos." }, 400);
  const body: Record<string, any> = lido.body;
  const acao = texto(body.acao, 20);

  // Webhook também aceito como ação, por segurança de roteamento.
  if (acao === "webhook") return tratarWebhook(req);

  // ---------- status: polling do lojista, sem dados pessoais ----------
  // Exige o token de acesso entregue na criação (guardamos só o hash).
  // Sem token ou token errado: 404 genérico, igual a pedido inexistente.
  if (acao === "status") {
    if (!(await rateCheck(`status:${ip}`, 60, 60))) {
      return json(req, { erro: "Muitas consultas seguidas. Aguarde um pouco." }, 429);
    }
    const pedidoId = texto(body.pedido_id, 60);
    const tokenAcesso = texto(body.token_acesso, 128);
    if (!/^[0-9a-f-]{36}$/i.test(pedidoId) || !tokenAcesso) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const busca = await sb(
      `postai_pedidos?id=eq.${pedidoId}&select=id,status,frete,taxa,total,tracking,pdf_url,etiqueta_id,dados`,
      "GET",
    );
    const pedido = Array.isArray(busca.data) ? busca.data[0] : null;
    const hashGuardado = String(pedido?.dados?.token_hash || "");
    if (!pedido || !hashGuardado || (await sha256Hex(tokenAcesso)) !== hashGuardado) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const liberado = pedido.status === "etiqueta_liberada";
    // Liberado: PDF/rastreio frescos da SuperFrete (fallback = gravado).
    const fresco = liberado
      ? await refrescarEtiqueta(pedido)
      : { tracking: null, pdf_url: null, ponto_postagem: null };
    return json(req, {
      status: pedido.status,
      frete: Number(pedido.frete),
      taxa: Number(pedido.taxa),
      total: Number(pedido.total),
      // Rastreio e PDF só depois de liberado.
      tracking: liberado ? fresco.tracking : null,
      pdf_url: liberado ? fresco.pdf_url : null,
      ponto_postagem: liberado ? fresco.ponto_postagem : null,
      transportadora: liberado ? nomeTransportadora(pedido.dados?.service) : null,
    });
  }

  // ---------- recuperar: voltar pra imprimir depois de fechar a página ----------
  // Cliente guarda o código do pedido (id) e usa o mesmo e-mail do Pix.
  // Só devolve status/tracking/pdf_url de etiqueta já liberada; código ou
  // e-mail errados (ou pedido não liberado) = 404 genérico, igual ao status.
  // Nunca devolve dados pessoais do envio.
  if (acao === "recuperar") {
    if (!(await rateCheck(`recuperar:${ip}`, 20, 60))) {
      return json(req, { erro: "Muitas consultas seguidas. Aguarde um pouco." }, 429);
    }
    const pedidoId = texto(body.pedido_id, 60);
    const email = texto(body.email, 120).toLowerCase();
    if (!/^[0-9a-f-]{36}$/i.test(pedidoId) || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const busca = await sb(
      `postai_pedidos?id=eq.${pedidoId}&select=id,status,frete,taxa,total,tracking,pdf_url,etiqueta_id,dados`,
      "GET",
    );
    const pedido = Array.isArray(busca.data) ? busca.data[0] : null;
    const emailGuardado = String(pedido?.dados?.emailLojista || "").toLowerCase();
    if (!pedido || !emailGuardado || email !== emailGuardado ||
        pedido.status !== "etiqueta_liberada") {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const fresco = await refrescarEtiqueta(pedido);
    return json(req, {
      status: pedido.status,
      frete: Number(pedido.frete),
      taxa: Number(pedido.taxa),
      total: Number(pedido.total),
      tracking: fresco.tracking,
      pdf_url: fresco.pdf_url,
      ponto_postagem: fresco.ponto_postagem,
      transportadora: nomeTransportadora(pedido.dados?.service),
    });
  }

  // ---------- reenviar_email: etiqueta também no e-mail do cliente ----------
  // Mesmo critério do recuperar: código + mesmo e-mail do Pix + etiqueta
  // liberada. Sem isso, 404 genérico. A falta da chave do Resend só é
  // revelada depois de validar pedido/e-mail.
  if (acao === "reenviar_email") {
    if (!(await rateCheck(`reenviar-email:${ip}`, 10, 60))) {
      return json(req, { erro: "Muitas tentativas seguidas. Aguarde um pouco." }, 429);
    }
    const pedidoId = texto(body.pedido_id, 60);
    const email = texto(body.email, 120).toLowerCase();
    if (!/^[0-9a-f-]{36}$/i.test(pedidoId) || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const busca = await sb(
      `postai_pedidos?id=eq.${pedidoId}&select=id,status,tracking,pdf_url,etiqueta_id,dados`,
      "GET",
    );
    const pedido = Array.isArray(busca.data) ? busca.data[0] : null;
    const emailGuardado = String(pedido?.dados?.emailLojista || "").toLowerCase();
    if (!pedido || !emailGuardado || email !== emailGuardado ||
        pedido.status !== "etiqueta_liberada") {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    if (!Deno.env.get("RESEND_API_KEY")) {
      return json(req,
        { erro: "Envio por e-mail ainda não configurado.", configurado: false },
        503,
      );
    }
    const fresco = await refrescarEtiqueta(pedido);
    const enviado = await enviarEtiquetaEmail(pedido, fresco.tracking, fresco.pdf_url);
    if (!enviado) {
      return json(req, { erro: "Não conseguimos enviar o e-mail agora. Tente de novo em instantes." }, 502);
    }
    return json(req, { ok: true });
  }

  // ---------- criar: pedido + Pix do Mercado Pago ----------
  if (acao === "criar") {
    if (!(await rateCheck(`criar:${ip}`, 10, 60))) {
      return json(req, { erro: "Muitas tentativas seguidas. Aguarde um minuto." }, 429);
    }
    if (!Deno.env.get("MERCADOPAGO_ACCESS_TOKEN") || !sfConfig() || !sbConfig()) {
      return json(req,
        { erro: "Pagamento automático ainda não configurado. Use o Pix manual abaixo.", configurado: false },
        503,
      );
    }

    const validado = validarEnvio(body);
    if ("erro" in validado) return json(req, { erro: validado.erro }, 400);
    const envio = validado.envio;

    // Limite por e-mail do lojista (hash na chave, sem guardar e-mail puro).
    const chaveEmail = `criar-email:${await sha256Hex(envio.emailLojista)}`;
    if (!(await rateCheck(chaveEmail, 5, 3600))) {
      return json(req, { erro: "Muitas tentativas com este e-mail. Aguarde um pouco e tente de novo." }, 429);
    }

    // Frete e conta calculados NO SERVIDOR; nada de total vindo do navegador.
    const frete = await recotarFrete(envio);
    if (frete === null) {
      return json(req, { erro: "Não conseguimos confirmar o frete agora. Cote de novo e tente outra vez." }, 400);
    }
    const conta = calcularConta(frete);

    // Token de acesso do status: devolvido uma única vez, guardado só o hash.
    const tokenAcesso = gerarTokenAcesso();
    const inserido = await sb("postai_pedidos", "POST", {
      status: "aguardando_pagamento",
      frete: conta.frete,
      taxa: conta.taxa,
      total: conta.total,
      servico: envio.service,
      dados: { ...envio, token_hash: await sha256Hex(tokenAcesso) },
    });
    const pedido = Array.isArray(inserido.data) ? inserido.data[0] : null;
    if (!inserido.ok || !pedido?.id) {
      return json(req, { erro: "Não foi possível criar o pedido agora. Tente de novo em instantes." }, 502);
    }

    const expira = new Date(Date.now() + 30 * 60_000);
    const expiraIso = expira.toISOString().replace("Z", "+00:00");
    const pagamento = await mercadoPago(
      "/v1/payments",
      "POST",
      {
        transaction_amount: conta.total,
        description: "Postai Envios - etiqueta",
        payment_method_id: "pix",
        payer: { email: envio.emailLojista },
        external_reference: pedido.id,
        notification_url: NOTIFICATION_URL,
        date_of_expiration: expiraIso,
      },
      pedido.id, // X-Idempotency-Key: repetir a chamada não duplica cobrança
    );

    const transacao = pagamento.data?.point_of_interaction?.transaction_data;
    if (!pagamento.ok || !transacao?.qr_code) {
      await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
        status: "erro_pagamento",
        erro: "Mercado Pago recusou a criação do Pix (HTTP " + pagamento.status + ").",
      }).catch(() => null);
      return json(req, { erro: "Não foi possível gerar o Pix agora. Tente de novo ou use o Pix manual abaixo." }, 502);
    }

    await sb(`postai_pedidos?id=eq.${pedido.id}`, "PATCH", {
      mp_payment_id: String(pagamento.data.id),
    }).catch(() => null);

    return json(req, {
      pedido_id: pedido.id,
      token_acesso: tokenAcesso,
      frete: conta.frete,
      taxa: conta.taxa,
      total: conta.total,
      seguro: envio.seguro,
      valor_segurado: envio.seguro ? envio.declarado : 0,
      pix_copia_e_cola: transacao.qr_code,
      qr_code_base64: transacao.qr_code_base64 || null,
      expira_em: pagamento.data.date_of_expiration || expiraIso,
      status: "aguardando_pagamento",
    });
  }

  return json(req, { erro: "Ação inválida." }, 400);
});
