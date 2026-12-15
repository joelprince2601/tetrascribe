I built TetraScribe for the Adaption x HackCulture Adaptive Intelligence Challenge: a 4B model that turns a security
request in plain language (English, Hindi, Tamil, Bengali or Spanish) into a Tetragon runtime-security policy for
Kubernetes, and a verifier that checks every policy before anyone applies it.

Why it matters: these policies run in the kernel and can kill processes. One wrong prefix takes production down.

What surprised me:
- Adaption's rewriter turned 184 "alert on X" requests into "block X". Fluent text is not the same as correct intent, so every rewritten prompt had to pass a literal-and-verb gate before it reached training.
- A 397B model with a strong prompt was correct on {FRONTIER}% of our test items. TetraScribe 4B, trained with Adaption AutoScientist on 7,446 verified rows, reaches {TUNED}%.
- The best test set is one nobody on the project wrote: 60 requests written blind to our data.

Everything is open: model, dataset, six frozen test sets, every raw output, and a demo that runs on a free CPU.
Demo: https://huggingface.co/spaces/JoelPrince26/tetrascribe
Code: https://github.com/joelprince2601/tetrascribe

@Adaption #AdaptiveIntelligenceChallenge #HackCulture #Kubernetes #eBPF #RuntimeSecurity
