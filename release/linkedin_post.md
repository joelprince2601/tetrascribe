I built TetraScribe for the Adaption x HackCulture Adaptive Intelligence Challenge. It turns a security request in plain language, in 13 languages, into a Tetragon runtime-security policy for Kubernetes, and a verifier checks every policy before anyone applies it.

Why it matters: these policies run in the kernel and can kill processes. One wrong prefix takes production down.

What I found:
- The 4B release is correct on 91.6% of 905 test items, from the request alone. Correct means the policy runs: it validates against the real schema and gives the right verdict on replayed events, not that a judge liked it.
- A model about 100 times larger, Qwen3.5-397B, given full instructions and four worked examples, reaches 63.4%, mostly because it refuses 29% of valid requests. On 100 requests written blind for the final version they tie, 61 to 61; when my model reads the verifier's findings and tries once more, it gets 77.
- The previous 4B was trained on five languages and already scored 94.3% on eight it never saw (Telugu, Marathi, Kannada, Malayalam, Gujarati, French, German, Portuguese). The release, trained on all thirteen, scores 98.3%. The 397B: 54.1%.
- The training platform's own judge and my executable metric disagreed. The judge ranked my 2B, 4B and 9B models in exactly the reverse order of how often their policies actually work. Because I had written the release rule down before training, the judge's favourite did not ship.
- A second run with the previous version's settings, which I committed to before launching it, met all four release conditions. My 2B version of it scores 84.8% and runs entirely in your browser.
- Where it still loses: on 60 older requests written blind to my data the 397B is ahead (60% vs 48%), and refusals remain the weakest skill. Both are in the results, not buried.

Everything is open and reproducible for free: models, dataset, nine frozen test sets, every raw output, an evaluation that reruns on free GitHub runners with no GPU, a GitHub Action that checks policies in pull requests, and a 2B model that runs entirely in your browser.

Run it in your browser: https://joelprince2601.github.io/tetrascribe/run.html
Play spot the bad policy: https://joelprince2601.github.io/tetrascribe/game.html
Code and results: https://github.com/joelprince2601/tetrascribe

#AdaptiveIntelligenceChallenge #HackCulture #Kubernetes #eBPF #RuntimeSecurity
