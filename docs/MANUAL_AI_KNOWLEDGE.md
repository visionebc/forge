<!-- group: User manual -->
<!-- screen: settings/ai_knowledge.html -->
# Knowledge base

Before ATLAS answers, it looks in the records of your FORGE: documents, cases, signatures and CVEs. This page shows what it can find there, so that its answers come from your data and not from its imagination.

> **Where to find it:** Settings › AI › Knowledge base (RAG).  
> **Who can use it:** administrators.

![The knowledge base](../static/manual/set_knowledge.webp)

1. **What is in it.** How many pieces of text from each source.
2. **How a question is answered.**
3. **Embedding model.** A small AI that finds texts with a similar meaning.

## Do I have to do something?

Usually not. It updates by itself every 10 minutes. Do something only if you see a red message:

1. The *embedding model* does not answer. If you use Ollama, run `ollama pull bge-m3` on its server.
2. Choose the provider and click **Save and re-index**.

Until then ATLAS still works, but it finds only exact words.

Chats, findings and test traffic are **never** in it.
