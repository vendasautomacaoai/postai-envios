// Postaí Envios — emissão de etiqueta via SuperFrete, token só no servidor.
// Segredo esperado: SUPERFRETE_TOKEN (Edge Functions > Secrets no Supabase).
// Opcional: SUPERFRETE_AMBIENTE = "producao" (padrão) ou "sandbox".
//
// SEGURANÇA: pagar etiqueta debita o saldo da carteira do dono, então esta
// função NÃO é pública. Ela exige o JWT de login do dono (Supabase Auth) no
// header Authorization e só aceita o e-mail do dono. Por isso, no painel,
// a função é criada com Verify JWT DESLIGADO: quem valida o login é este
// código (o JWT do dono não é o mesmo tipo de token que o Verify JWT do
// gateway espera para liberar a chamada, e a checagem de e-mail é nossa).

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
    "Access-Control-Allow-Methods": "POST, OPTIONS",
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

const EMAIL_DONO = "vendas.automacao.ai@gmail.com";

// Seguro ligado por padrão (decisão do dono); só desliga com false explícito.
// Chamadas antigas sem o flag continuam com seguro, como sempre foi.
const flagSeguro = (v: unknown) => !(v === false || v === "false" || v === 0 || v === "0");

const digitos = (v: unknown) => String(v ?? "").replace(/\D/g, "");
const texto = (v: unknown, max = 120) => String(v ?? "").trim().slice(0, max);
const num = (v: unknown, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
};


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

// Valida o login do dono: JWT do Supabase Auth no Authorization.
// SUPABASE_URL e SUPABASE_ANON_KEY são injetados automaticamente nas
// Edge Functions. Retorna true só se o e-mail for o do dono.
async function ehDono(req: Request): Promise<boolean> {
  const auth = req.headers.get("authorization") || "";
  const jwt = auth.replace(/^Bearer\s+/i, "").trim();
  if (!jwt) return false;
  const url = Deno.env.get("SUPABASE_URL");
  const anon = Deno.env.get("SUPABASE_ANON_KEY");
  if (!url || !anon) return false;
  try {
    const resp = await fetch(`${url}/auth/v1/user`, {
      headers: { apikey: anon, Authorization: `Bearer ${jwt}` },
    });
    if (!resp.ok) return false;
    const user = await resp.json().catch(() => null);
    return String(user?.email || "").toLowerCase() === EMAIL_DONO;
  } catch {
    return false;
  }
}

type Endereco = {
  name: string;
  address: string;
  number: string;
  district: string;
  city: string;
  state_abbr: string;
  postal_code: string;
};

// Valida e monta um endereço no formato da SuperFrete. Retorna null se faltar algo.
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

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });
  if (req.method !== "POST") return json(req, { erro: "Método não permitido." }, 405);

  if (corpoGrande(req)) return json(req, { erro: "Dados inválidos." }, 413);
  const ip = ipCliente(req);
  if (!(await rateCheck(`etiqueta:${ip}`, 10, 60))) {
    return json(req, { erro: "Muitas tentativas seguidas. Aguarde um minuto." }, 429);
  }

  // Login do dono obrigatório em TODAS as ações.
  if (!(await ehDono(req))) {
    return json(req, { erro: "Acesso restrito: faça login como dono para emitir etiqueta." }, 401);
  }

  const token = Deno.env.get("SUPERFRETE_TOKEN");
  if (!token) {
    return json(req, { erro: "Integração ainda não configurada no servidor.", configurado: false }, 503);
  }
  const ambiente = (Deno.env.get("SUPERFRETE_AMBIENTE") || "producao").toLowerCase();
  const base = ambiente === "sandbox" ? "https://sandbox.superfrete.com" : "https://api.superfrete.com";
  const headers = {
    Authorization: `Bearer ${token}`,
    "User-Agent": "PostaiEnvios/1.0 (josueappsantos@gmail.com)",
    Accept: "application/json",
    "Content-Type": "application/json",
  };

  const lido = await lerJson(req);
  if ("grande" in lido) return json(req, { erro: "Dados inválidos." }, 413);
  if ("invalido" in lido) return json(req, { erro: "Dados inválidos." }, 400);
  const body: Record<string, any> = lido.body;
  const acao = texto(body.acao, 20);

  // Chama a SuperFrete e devolve {ok, status, data} sem vazar o token.
  async function superfrete(path: string, method: string, payload?: unknown) {
    const resp = await fetch(`${base}${path}`, {
      method,
      headers,
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => null);
    return { ok: resp.ok, status: resp.status, data };
  }

  // ---------- criar: monta a etiqueta (pending), NÃO paga ----------
  if (acao === "criar") {
    const from = montarEndereco(body.from);
    const to = montarEndereco(body.to);
    if (!from) return json(req, { erro: "Confira os dados do remetente: nome, endereço completo e CEP com 8 dígitos." }, 400);
    if (!to) return json(req, { erro: "Confira os dados do destinatário: nome, endereço completo e CEP com 8 dígitos." }, 400);

    const documento = digitos(body.to?.document);
    if ((documento.length !== 11 && documento.length !== 14) ||
        (documento.length === 11 && !cpfValido(documento))) {
      return json(req, { erro: "Informe um CPF válido (11 dígitos) ou CNPJ (14 dígitos) do destinatário." }, 400);
    }
    const emailDest = texto(body.to?.email, 120);

    // Serviços: 1 PAC, 2 SEDEX, 17 Mini Envios, 3 Jadlog, 31 Loggi.
    const service = Number(body.service);
    if (![1, 2, 17, 3, 31].includes(service)) {
      return json(req, { erro: "Escolha uma transportadora válida na cotação." }, 400);
    }

    // Produto: nome, quantidade e valor unitário.
    const produtoRaw = Array.isArray(body.products) ? body.products[0] : null;
    const produtoNome = texto(produtoRaw?.name, 80);
    const quantidade = num(produtoRaw?.quantity, 1, 100);
    const valorUnitario = num(produtoRaw?.unitary_value, 0.01, 3000);
    if (!produtoNome || !quantidade || !Number.isInteger(quantidade) || !valorUnitario) {
      return json(req, { erro: "Informe nome do produto, quantidade e valor." }, 400);
    }

    // Caixa: a da cotação quando existir; mesmos limites da cotação.
    const vol = body.volumes ?? {};
    const height = num(vol.height, 1, 100);
    const width = num(vol.width, 1, 100);
    const length = num(vol.length, 1, 100);
    const weight = num(vol.weight, 0.01, 30);
    if (!height || !width || !length || !weight) {
      return json(req, { erro: "Peso até 30 kg e medidas até 100 cm por lado." }, 400);
    }

    const declarado = Math.min(quantidade * valorUnitario, 3000);
    const seguro = flagSeguro(body.seguro);

    const { ok, status, data } = await superfrete("/api/v0/cart", "POST", {
      from,
      to: {
        ...to,
        document: documento,
        ...(emailDest ? { email: emailDest } : {}),
      },
      service,
      products: [{ name: produtoNome, quantity: quantidade, unitary_value: valorUnitario }],
      volumes: { height, width, length, weight },
      // Sem seguro, a doc da SuperFrete pede insurance_value null.
      options: { insurance_value: seguro ? declarado : null, receipt: false, own_hand: false },
      platform: "postaienvios",
    });

    if (!ok || !data?.id) {
      console.error("etiqueta criar SuperFrete", status, String(data?.message || "").slice(0, 200));
      return json(req, { erro: "Não foi possível criar a etiqueta. Confira os dados e tente de novo." }, 502);
    }
    // Etiqueta criada como "pending": ainda não houve cobrança.
    return json(req, {
      ambiente,
      id: data.id,
      preco: Number(data.price) || null,
      status: data.status || "pending",
      seguro,
      valor_segurado: seguro ? declarado : 0,
    });
  }

  // ---------- pagar: debita o saldo da carteira (checkout) ----------
  if (acao === "pagar") {
    const id = texto(body.id, 80);
    if (!id) return json(req, { erro: "Etiqueta não informada." }, 400);

    const { ok, status, data } = await superfrete("/api/v0/checkout", "POST", { orders: [id] });

    if (!ok) {
      const msg = String(data?.message || "");
      if (status === 409 && /sem saldo/i.test(msg)) {
        return json(req, { erro: "Sem saldo na carteira SuperFrete. Recarregue o saldo e tente pagar de novo — a etiqueta continua criada, sem cobrança." }, 409);
      }
      if (status === 409 && /já comprado|ja comprado/i.test(msg)) {
        return json(req, { erro: "Esta etiqueta já foi paga. Consulte o rastreio ou baixe o PDF." }, 409);
      }
      console.error("etiqueta pagar SuperFrete", status, msg.slice(0, 200));
      return json(req, { erro: "Não foi possível pagar a etiqueta agora." }, 502);
    }

    // Checkout pode devolver a lista de pedidos ou o pedido direto.
    const pedido = Array.isArray(data) ? data[0] : (data?.orders?.[0] ?? data);
    return json(req, {
      ambiente,
      id,
      status: pedido?.status || "released",
      tracking: pedido?.tracking || null,
      preco: Number(pedido?.price) || null,
    });
  }

  // ---------- imprimir: URL do PDF da etiqueta ----------
  if (acao === "imprimir") {
    const id = texto(body.id, 80);
    if (!id) return json(req, { erro: "Etiqueta não informada." }, 400);

    const { ok, status, data } = await superfrete("/api/v0/tag/print", "POST", { orders: [id] });
    if (!ok || !data?.url) {
      console.error("etiqueta imprimir SuperFrete", status, String(data?.message || "").slice(0, 200));
      return json(req, { erro: "Não foi possível gerar o PDF da etiqueta. Ela precisa estar paga." }, 502);
    }
    return json(req, { ambiente, id, url: data.url });
  }

  // ---------- consultar: status e rastreio ----------
  if (acao === "consultar") {
    const id = texto(body.id, 80);
    if (!id) return json(req, { erro: "Etiqueta não informada." }, 400);

    const { ok, status, data } = await superfrete(`/api/v0/order/info/${encodeURIComponent(id)}`, "GET");
    if (!ok || !data) {
      console.error("etiqueta consultar SuperFrete", status, String(data?.message || "").slice(0, 200));
      return json(req, { erro: "Não foi possível consultar esta etiqueta." }, 502);
    }
    return json(req, {
      ambiente,
      id,
      status: data.status || null,
      tracking: data.tracking || null,
      preco: Number(data.price) || null,
    });
  }

  return json(req, { erro: "Ação inválida." }, 400);
});
