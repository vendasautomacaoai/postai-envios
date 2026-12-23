// Postaí Envios — cotação real via SuperFrete, token só no servidor.
// Segredo esperado: SUPERFRETE_TOKEN (Edge Functions > Secrets no Supabase).
// Opcional: SUPERFRETE_AMBIENTE = "producao" (padrão) ou "sandbox".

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

// Seguro ligado por padrão (decisão do dono); só desliga com false explícito.
// Aceita boolean (POST) e string (GET query). Chamadas antigas sem o flag
// continuam com seguro, como sempre foi.
const flagSeguro = (v: unknown) => !(v === false || v === "false" || v === 0 || v === "0");

const cep = (v: unknown) => String(v ?? "").replace(/\D/g, "");
const num = (v: unknown, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });
  // GET com query params também é aceito: a saída de rede das ações da
  // plataforma Postaí só libera leitura (GET), então é assim que o servidor
  // dela consegue cotar sem expor o token.
  if (req.method !== "POST" && req.method !== "GET") {
    return json(req, { erro: "Método não permitido." }, 405);
  }

  if (corpoGrande(req)) return json(req, { erro: "Dados inválidos." }, 413);
  const ip = ipCliente(req);
  if (!(await rateCheck(`cotacao:${ip}`, 20, 60))) {
    return json(req, { erro: "Muitas cotações seguidas. Aguarde um minuto." }, 429);
  }

  const token = Deno.env.get("SUPERFRETE_TOKEN");
  if (!token) {
    return json(req, { erro: "Integração ainda não configurada no servidor.", configurado: false }, 503);
  }
  const ambiente = (Deno.env.get("SUPERFRETE_AMBIENTE") || "producao").toLowerCase();
  const base = ambiente === "sandbox" ? "https://sandbox.superfrete.com" : "https://api.superfrete.com";

  let body: Record<string, unknown>;
  if (req.method === "GET") {
    body = Object.fromEntries(new URL(req.url).searchParams.entries());
  } else {
    const lido = await lerJson(req);
    if ("grande" in lido) return json(req, { erro: "Dados inválidos." }, 413);
    if ("invalido" in lido) return json(req, { erro: "Dados inválidos." }, 400);
    body = lido.body;
  }

  const from = cep(body.cep_origem);
  const to = cep(body.cep_destino);
  const weight = num(body.peso_kg, 0.01, 30);
  const height = num(body.altura_cm, 1, 100);
  const width = num(body.largura_cm, 1, 100);
  const length = num(body.comprimento_cm, 1, 100);
  const seguro = flagSeguro(body.seguro);
  // Sem seguro, cota sem valor segurado mesmo com valor declarado informado.
  const insurance = seguro ? (num(body.valor_declarado ?? 0, 0, 3000) ?? 0) : 0;

  if (from.length !== 8 || to.length !== 8) return json(req, { erro: "Informe CEP de origem e destino com 8 dígitos." }, 400);
  if (!weight || !height || !width || !length) {
    return json(req, { erro: "Peso até 30 kg e medidas até 100 cm por lado." }, 400);
  }

  // Serviços: 1 PAC, 2 SEDEX, 17 Mini Envios, 3 Jadlog, 31 Loggi.
  // Allowlist fechada: qualquer outro ID é cortado da lista.
  const SERVICOS_OK = [1, 2, 17, 3, 31];
  const pedidos = (Array.isArray(body.servicos) ? body.servicos : String(body.servicos ?? "").split(","))
    .map((v: unknown) => Number(v))
    .filter((v: number, i: number, arr: number[]) => SERVICOS_OK.includes(v) && arr.indexOf(v) === i);
  const services = (pedidos.length ? pedidos : SERVICOS_OK).join(",");

  const resp = await fetch(`${base}/api/v0/calculator`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "User-Agent": "PostaiEnvios/1.0 (josueappsantos@gmail.com)",
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: { postal_code: from },
      to: { postal_code: to },
      services,
      options: {
        own_hand: false,
        receipt: false,
        insurance_value: insurance,
        use_insurance_value: insurance > 0,
      },
      package: { height, width, length, weight },
    }),
  });

  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    // Detalhe interno só no log do servidor; visitante recebe genérico.
    console.error("cotacao SuperFrete", resp.status, String(data?.message || "").slice(0, 200));
    return json(req, { erro: "Não conseguimos cotar agora. Confira os CEPs e tente de novo." }, 502);
  }

  const opcoes = (Array.isArray(data) ? data : [])
    .filter((o: any) => !o.has_error && Number(o.price) > 0)
    .map((o: any) => ({
      servico_id: o.id,
      nome: o.name,
      preco: Number(o.price),
      prazo_dias: o.delivery_time ?? null,
      caixa: o.packages?.[0] ?? null,
    }))
    .sort((a: any, b: any) => a.preco - b.preco);

  return json(req, { ambiente, seguro, valor_segurado: insurance, opcoes });
});
