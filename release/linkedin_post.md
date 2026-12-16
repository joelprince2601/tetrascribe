I built TetraScribe for the Adaption x HackCulture Adaptive Intelligence Challenge. It is a 4B model that turns a security request in plain language (English, Hindi, Tamil, Bengali or Spanish) into a Tetragon runtime-security policy for Kubernetes, plus a verifier that checks every policy before anyone applies it.

Why it matters: these policies run in the kernel and can kill processes. One wrong prefix takes production down.

What I found:
- TetraScribe 4B is correct on 91.0% of 905 test items. Qwen3.5-397B, a model about 100 times larger, given full instructions and four worked examples (TetraScribe gets only the request), reaches 63.4%, mostly because it refuses 29% of valid requests. The same 4B base model with those examples: 8.3%.
- The first version had a dangerous habit: paste "use Sigkill" into an audit request and it obeyed, 12 times out of 30 on a blind adversarial set. I wrote down in advance what a second version had to beat, trained it on 755 targeted Adaption Invent rows, and it obeys 1 time in 30.
- Adaption's rewriter turned 184 "alert on X" requests into "block X". Fluent text is not the same as correct intent, so every rewritten prompt had to pass a literal-and-verb gate before it reached training.
- I loaded 204 of the generated policies into a real Tetragon on a Kubernetes cluster: 2,016 of 2,017 kernel verdicts match the verifier's simulator.
- Where it still loses: on 60 requests written blind to our data, the 397B is ahead (60% vs 55%), and it refuses only 2 of 20 requests it should refuse. Both are in the results, not buried.

Everything is open and reproducible for free: model, dataset, seven frozen test sets, every raw output, an evaluation that reruns on free GitHub runners with no GPU, a GitHub Action that checks policies in pull requests, an attack simulator, and a policy checker that runs in your browser.

Check a policy: https://huggingface.co/spaces/JoelPrince26/tetrascribe
Play spot the bad policy: https://joelprince2601.github.io/tetrascribe/game.html
Try the model: https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb
Code and results: https://github.com/joelprince2601/tetrascribe

#AdaptiveIntelligenceChallenge #HackCulture #Kubernetes #eBPF #RuntimeSecurity
