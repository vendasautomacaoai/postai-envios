-- Postaí Envios — segurança: rate limit persistente das Edge Functions.
-- Rodar UMA vez no Supabase: projeto postai-envios > SQL Editor > colar > Run.
-- Rodar ANTES de redeployar as functions postai-cotacao, postai-etiqueta e
-- postai-pagamento (elas chamam a RPC abaixo; sem ela, caem no limite de
-- memória apertado, metade do teto — não abrem a porta).
--
-- A tabela guarda só chave de contagem (ex.: "cotacao:203.0.113.7" ou
-- "criar-email:<hash sha256>"), janela e contador. Sem dados pessoais
-- em texto puro. RLS ligado SEM policy pública: só a service role acessa.

create table if not exists public.postai_rate_limit (
  chave text not null,
  janela timestamptz not null,
  contador int not null default 0,
  primary key (chave, janela)
);

alter table public.postai_rate_limit enable row level security;

-- Sem policies de propósito: anon/authenticated não leem nem escrevem.
revoke all on table public.postai_rate_limit from public, anon, authenticated;

-- Índice para a limpeza de janelas velhas.
create index if not exists postai_rate_limit_janela_idx
  on public.postai_rate_limit (janela);

-- Conta 1 uso da chave na janela fixa atual e diz se ainda está dentro
-- do limite. Atômico: insert ... on conflict incrementa sem corrida
-- entre chamadas simultâneas. Limpa as janelas anteriores da mesma chave.
-- Retorna true = pode seguir; false = estourou o limite.
create or replace function public.postai_rate_check(
  p_chave text,
  p_limite int,
  p_janela_seg int
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_janela timestamptz;
  v_contador int;
begin
  -- Entrada inválida não abre a porta.
  if p_chave is null or length(p_chave) = 0 or length(p_chave) > 200
     or p_limite is null or p_limite < 1
     or p_janela_seg is null or p_janela_seg < 1 or p_janela_seg > 86400 then
    return false;
  end if;

  -- Janela fixa alinhada ao relógio (ex.: minuto cheio, hora cheia).
  v_janela := to_timestamp(
    floor(extract(epoch from now()) / p_janela_seg) * p_janela_seg
  );

  -- Limpa janelas velhas desta chave (mantém só a atual).
  delete from public.postai_rate_limit
   where chave = p_chave
     and janela < v_janela;

  insert into public.postai_rate_limit (chave, janela, contador)
  values (p_chave, v_janela, 1)
  on conflict (chave, janela)
  do update set contador = public.postai_rate_limit.contador + 1
  returning contador into v_contador;

  return v_contador <= p_limite;
end;
$$;

-- Só a service role (dentro das Edge Functions) pode chamar a RPC.
-- Sem isto, qualquer um com a chave pública contaria/zeraria limites.
revoke all on function public.postai_rate_check(text, int, int)
  from public, anon, authenticated;
grant execute on function public.postai_rate_check(text, int, int)
  to service_role;
