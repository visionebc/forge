<!-- group: User manual -->
<!-- screen: settings/ai.html -->
# AI providers & data policy

Tells FORGE which AI to use and what it may send to it. It can be an AI in your own network, where no data leaves the company, or a service on the Internet.

> **Where to find it:** Settings › AI › Providers & data policy.  
> **Who can use it:** administrators.

![The AI providers](../static/manual/set_ai.webp)

1. **Providers.** *default* is the one that is used. *self-hosted* is in your network.
2. **Test.** Asks the AI something and shows if it answers.
3. **Add provider.**
4. **Data policy.** Whether data may leave your network.

## Connect an AI

1. Open **Add provider** and choose the kind:

| You have | Kind | Base URL |
|---|---|---|
| Ollama in your network | Ollama | `http://ai.example.com:11434` |
| A gateway of your company, or vLLM | OpenAI-compatible | The address they gave you |
| An account of Anthropic | Anthropic | `https://api.anthropic.com` |

2. Write the **Model** and, if it needs one, the **API key**.
3. If it is on the Internet, tick **hosted**.
4. Click **Add**, then **Test**, then **Make default**.

## May data leave the company?

By default, no. A *hosted* provider only works if you also tick **Allow sending (redacted) records to hosted providers**. FORGE removes passwords and keys from the text first, but the content of your research does leave. Ask the person responsible for data protection before.
