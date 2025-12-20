# authentication
Right now I have some vague idea that multiple providers (FB, GH, MSFT, etc) should be wrapped in an open provider.  The details are foggy.  This would be somehow different from Okta.

## Identity
There seem to be two kinds of identity:
(1) Public - That which we want to share with the world, including email addresses, social accounts we're proud of an so on.
(2) Private - Burner accounts used for anonymity, bank accounts and so on.

1Password does a good job at handling 1.  2 is not well served.  That's back to the walled garden issue.

vCard - Use for identity. Strength of identity based on number of contact methods and if they are verified.

vCard - This is a dumb little one. Apple, Google, etc all have propriety formats. But support here is so broad and the standard so ridiculously simple that they seem to grudgingly support it. There may be an opportunity to store identity this way.
