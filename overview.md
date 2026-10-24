## What does the app do?
A user imports or adds a book review, and the app enriches it with searchable information. Later, the user asks a natural-language question and gets an answer grounded in their own reviews.

## What is the source of truth?
The user made reviews. The metadata is not the source of truth, and only exists to help retrieve data.

## What is persistent?
Book records, original reviews, metadata, and the embeddings. There is not a user profile or preference list saved as that can interfere with the user made reviews being the source of truth.

## What is the core technical concept?
Embedding based retrieval and RAG to answer user queries, with a comparison between embeddings of original reviews and embeddings of enriched representations.

## What does a successful answer look like?
It finds relevant books, uses the original reviews as evidence, distinguishes explicit opinions from inferences, and admits when the evidence is insufficient.

## What queries is it expected to answer?
"Book about ____" ex: eating metals, and it should identify Mistborn
"Books where the character relationships felt earned" pulling up the associated books from the reviws, regardless if the user specifically said 'character relationships felt earned'. 
